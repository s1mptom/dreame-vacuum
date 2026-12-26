"""Self-check for the fork's Mi Home patches, against a stubbed cloud (no network, no Home Assistant).

Run: uv run --with numpy,pycryptodome,python-miio,mini-racer,paho-mqtt,pillow,pyopenssl,certifi,requests \
    python -m unittest discover tests
"""

import base64
import json
import os
import sys
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = os.environ.get("DREAME_ROOT", os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "custom_components", "dreame_vacuum"))

from dreame import protocol  # noqa: E402
from dreame.device import DreameVacuumDevice  # noqa: E402
from dreame.exceptions import DeviceException  # noqa: E402

MiHome = protocol.DreameVacuumMiHomeCloudProtocol
BATCHES = [[{"did": str(i), "siid": 1, "piid": i}] for i in range(4)]


class Cloud:
    """Xiaomi account host and rpc host in one; answers only the token it issued last."""

    def __init__(self):
        self.issued = 0
        self.valid = "t0"
        self.account_up = True
        self.reject_all = False
        self.lost = set()  # dids whose batch never gets an answer
        self.posts = 0
        self.before_answer = lambda: None

    @staticmethod
    def ssecurity(token):
        return base64.b64encode(token.encode().ljust(16, b"0")).decode()

    def session(self):
        return SimpleNamespace(cookies=protocol.requests.cookies.RequestsCookieJar(), get=self.get, post=self.post, close=lambda: None)

    def get(self, url, **_):
        if not self.account_up:
            raise OSError("account host is down")
        if "serviceLogin" in url:
            self.issued += 1
            body = {"code": 0, "userId": 1, "ssecurity": self.ssecurity(f"t{self.issued}"), "location": "https://sts", "passToken": "p"}
            return SimpleNamespace(status_code=200, text="&&&START&&&" + json.dumps(body), cookies=[])
        self.valid = f"t{self.issued}"
        cookie = SimpleNamespace(name="serviceToken", value=self.valid, domain="sts")
        return SimpleNamespace(status_code=200, text="ok", cookies=[cookie])

    def post(self, url, cookies, data, **_):
        self.posts += 1
        token = cookies["serviceToken"]
        if self.reject_all or token != self.valid:
            return SimpleNamespace(status_code=401, text='{"code":2,"message":"auth error"}')
        signer = SimpleNamespace(_ssecurity=self.ssecurity(token))
        key = MiHome.signed_nonce(signer, data["_nonce"])
        # The signature covers the encrypted fields: a replay that encrypted them twice decodes to garbage
        params = json.loads(MiHome.decrypt_rc4(key, data["data"]))
        asked = params.get("params")
        if isinstance(asked, list) and self.lost & {item["did"] for item in asked}:
            raise OSError("read timed out")
        body = {"code": 0, "result": [{**item, "code": 0, "value": 1} for item in asked] if isinstance(asked, list) else {}}
        self.before_answer()
        cipher = MiHome.decrypt_rc4(key, base64.b64encode(json.dumps(body).encode()).decode())
        return SimpleNamespace(status_code=200, text=base64.b64encode(cipher).decode())


class MiHomeCloudTest(unittest.TestCase):
    def setUp(self):
        self.cloud = Cloud()
        patcher = mock.patch.object(protocol.requests, "session", self.cloud.session)
        patcher.start()
        self.addCleanup(patcher.stop)
        auth_key = f"t0 {Cloud.ssecurity('t0')} 1 client p"
        self.protocol = protocol.DreameVacuumProtocol(
            username="u", password="p", country="cn", prefer_cloud=True, auth_key=auth_key, device_id="1"
        )
        for client in (self.protocol.cloud, self.protocol.device_cloud):
            client._did = "1"
            client.login_step_2 = lambda: False  # never fall back to the password
            self.assertTrue(client.login())
        self.addCleanup(self.protocol.disconnect)
        self.assertEqual(self.cloud.issued, 0)

    def poll(self):
        return self.protocol.get_properties_batches(BATCHES)

    def test_expired_token_costs_one_login_and_no_batch(self):
        self.cloud.valid = "revoked"
        self.assertNotIn(None, self.poll())
        self.assertEqual(self.cloud.issued, 1)

    def test_session_recovers_after_failed_renewal(self):
        self.cloud.valid = "revoked"
        self.cloud.account_up = False
        self.assertIn(None, self.poll())
        self.assertFalse(self.protocol.connected)
        self.cloud.account_up = True
        self.assertNotIn(None, self.poll())
        self.assertTrue(self.protocol.connected)

    def test_map_session_is_marked_dead_after_failed_renewal(self):
        # device.connect_cloud() logs in again only when both flags are down
        self.cloud.valid = "revoked"
        self.cloud.account_up = False
        self.assertIsNone(self.protocol.cloud.send("x", [], 0))
        self.assertFalse(self.protocol.cloud.logged_in)
        self.assertFalse(self.protocol.cloud.connected)

    def test_requests_do_not_hammer_the_login(self):
        self.cloud.reject_all = True
        client = self.protocol.device_cloud
        for _ in range(5):
            client.send_batches("get_properties", BATCHES, 0)
        self.assertEqual(self.cloud.issued, 1)

    def test_outage_does_not_wait_for_every_batch(self):
        self.cloud.lost = {item["did"] for batch in BATCHES for item in batch}
        self.cloud.posts = 0
        batches = BATCHES * 10
        with mock.patch.object(self.protocol.device_cloud, "check_login", lambda *_: threading.Event().wait(0.01)):
            results = self.protocol.get_properties_batches(batches, retry_count=0)
        self.assertEqual(results, [None])
        self.assertLess(self.cloud.posts, 10)

    def test_no_thread_outlives_the_poll(self):
        # Home Assistant waits up to 10 s for leftover non-daemon threads when it stops
        self.poll()
        for thread in threading.enumerate():
            if thread.name.startswith("dreame-rpc"):
                thread.join(1)
                self.assertFalse(thread.is_alive())

    def test_answer_survives_a_renewal_made_meanwhile(self):
        client = self.protocol.device_cloud
        self.cloud.before_answer = lambda: setattr(client, "_ssecurity", Cloud.ssecurity("t9"))
        self.assertEqual(client.send("get_properties", BATCHES[0], 0)[0]["value"], 1)

    def test_lost_batch_fails_the_poll(self):
        self.cloud.lost = {"3"}
        results = self.poll()
        self.assertEqual([result is None for result in results], [False, False, False, True])
        self.assertFalse(self.protocol.connected)
        fake = SimpleNamespace(
            _protocol=self.protocol,
            _ready=False,
            property_mapping={prop: {"siid": 1, "piid": 1} for prop in protocol_properties()},
        )
        with self.assertRaises(DeviceException):
            DreameVacuumDevice._request_properties(fake, protocol_properties())


def protocol_properties():
    from dreame.types import BULK_PROPERTIES, UNUSED_PROPERTIES, DreameVacuumProperty

    skip = {DreameVacuumProperty.CLEANING_PROGRESS_INFO, *BULK_PROPERTIES, *UNUSED_PROPERTIES}
    return [prop for prop in DreameVacuumProperty if prop not in skip][:60]


if __name__ == "__main__":
    unittest.main()
