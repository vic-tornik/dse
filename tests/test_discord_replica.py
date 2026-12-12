from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import shutil
import threading
from unittest.mock import patch

import httpx

from dse import catalog, dcf, discord_replica
from dse.discord_transport import ATTACHMENT, DiscordError, DiscordTarget, DiscordTransport, UploadRejected
from test_operations import OperationFixture


class DiscordReplicaTests(OperationFixture):
    def setUp(self):
        super().setUp()
        self.target = DiscordTarget("100", "200", "development-token")
        self.settings = replace(self.settings, discord=self.target)
        self.record, _, _ = self.sealed(b"private replica content")
        self.obj, self.ver = self.record["object_id"], self.record["version_id"]
        catalog.commit(self.store, self.principal.keyring, self.obj, self.ver, "none", dsn=self.principal.dsn)
        self.posts = 0
        self.requests = []
        self.body = b""
        self.url = f"https://cdn.discordapp.com/attachments/100/400/{ATTACHMENT}?ex=future"
        self.fail_post = None
        self.block_post = None
        self.enterContext(patch.object(discord_replica, "DiscordTransport", self.transport))

    def transport(self, target):
        return DiscordTransport(target, transport=httpx.MockTransport(self.handle))

    def handle(self, request):
        self.requests.append(request)
        if request.url.host == "cdn.discordapp.com":
            self.assertNotIn("authorization", request.headers)
            return httpx.Response(200, stream=httpx.ByteStream(self.body))
        self.assertEqual(request.url.host, "discord.com")
        self.assertEqual(request.headers["Authorization"], "Bot development-token")
        if request.method == "POST":
            self.posts += 1
            if self.block_post is not None:
                started, proceed = self.block_post
                started.set()
                if not proceed.wait(8):
                    raise RuntimeError("Timed out waiting for competing writer")
            if self.fail_post == 429:
                return httpx.Response(429, headers={"Retry-After": "4"})
            from email import policy
            from email.parser import BytesParser
            header = f"Content-Type: {request.headers['content-type']}\r\n\r\n".encode()
            payload = BytesParser(policy=policy.default).parsebytes(header + request.read())
            fields = list(payload.iter_parts())
            self.assertIn('"parse": []', fields[0].get_payload())
            self.assertEqual(fields[1].get_filename(), ATTACHMENT)
            self.body = fields[1].get_payload(decode=True)
            if self.fail_post == "lost":
                raise httpx.ReadTimeout("simulated lost create response")
        import json
        message = {"id": "300", "channel_id": "100", "author": {"id": "200", "bot": True},
                   "attachments": [{"id": "400", "filename": ATTACHMENT,
                                    "size": len(self.body), "url": self.url}]}
        return httpx.Response(200, stream=httpx.ByteStream(json.dumps(message).encode()))

    def replicate(self, **kwargs):
        return discord_replica.replicate(self.settings, self.principal, self.obj, self.ver, **kwargs)

    def test_publishes_and_recovers_via_normal_api(self):
        self.assertEqual(self.replicate()["state"], "REPLICA_VERIFIED")
        self.assertEqual(self.replicate()["message_id"], "300")
        self.assertEqual(self.posts, 1)
        self.assertNotIn(b"private replica content", self.body)
        self.assertNotIn(b"manifest.json", self.body)
        self.assertNotIn(self.principal.keyring.tenant.encode(), self.body)
        shutil.rmtree(self.store / self.ver)
        from fastapi.testclient import TestClient
        from dse.api import create_app
        url = f"/v1/objects/{self.obj}/versions/{self.ver}/content"
        with TestClient(create_app(self.settings), headers={"Authorization": "Bearer " + self.token}) as client:
            self.assertEqual(client.get(url).content, b"private replica content")
            self.body = b"!" + self.body[1:]
            self.assertEqual(client.get(url).status_code, 503)
        self.assertEqual(list(self.settings.temporary.iterdir()), [])

    def test_lost_create_response_recovers_without_posting_again(self):
        self.fail_post = "lost"
        with self.assertRaises(discord_replica.PendingReplica):
            self.replicate()
        self.fail_post = None
        shutil.rmtree(self.store / self.ver)
        with self.assertRaises(discord_replica.PendingReplica):
            self.replicate()
        self.assertEqual(self.replicate(message_id="300")["attachment_id"], "400")
        self.assertEqual(self.posts, 1)

    def test_concurrent_create_has_one_post(self):
        started, proceed = self.block_post = (threading.Event(), threading.Event())
        with ThreadPoolExecutor(1) as pool:
            first = pool.submit(self.replicate)
            try:
                self.assertTrue(started.wait(8))
                with self.assertRaises(discord_replica.PendingReplica):
                    self.replicate()
            finally:
                proceed.set()
            self.assertEqual(first.result(timeout=8)["message_id"], "300")
        self.assertEqual(self.posts, 1)

    def test_rate_limit_rejection_can_retry(self):
        self.fail_post = 429
        with self.assertRaisesRegex(UploadRejected, "4 seconds"):
            self.replicate()
        self.assertEqual(self.posts, 1)
        self.fail_post = None
        self.assertEqual(self.replicate()["state"], "REPLICA_VERIFIED")

    def test_invalid_cdn_destination_never_fetched(self):
        self.url = f"https://cdn.discordapp.com.evil.example/attachments/100/400/{ATTACHMENT}?ex=future"
        with self.assertRaisesRegex(DiscordError, "attachment metadata"):
            self.replicate()
        self.assertEqual({r.url.host for r in self.requests}, {"discord.com"})

    def test_permissions_and_size_checked_before_network(self):
        reader = replace(self.principal, actions=frozenset({"read"}))
        with self.assertRaises(PermissionError):
            discord_replica.replicate(self.settings, reader, self.obj, self.ver)
        with patch.object(discord_replica, "MAX_BUNDLE", 20):
            with self.assertRaisesRegex(ValueError, "replica limit"):
                self.replicate()
        self.assertEqual(self.requests, [])

    def test_catalog_binding_and_attachment_receipt(self):
        self.replicate()
        with self.assertRaisesRegex(ValueError, "Login and keyring"):
            catalog._query("SELECT dse.discord_replica(%s,%s,%s,%s,%s)",
                (dcf.uuid7(), self.principal.keyring.signer_id, self.obj, self.ver, self.target.channel_id),
                dsn=self.principal.dsn)
        changed = replace(self.settings, discord=replace(self.target, channel_id="101"))
        record = catalog.describe(self.principal.keyring, self.obj, self.ver, dsn=self.principal.dsn)
        with self.assertRaisesRegex(dcf.InvalidData, "No verified"):
            discord_replica.restore(changed, self.principal, self.obj, self.ver, record, self.base / "out")

    def test_retry_after_known_message_id_reuses_receipt(self):
        valid_url = self.url
        self.url = "https://wrong.example/dse"
        with self.assertRaises(DiscordError):
            self.replicate()
        self.url = valid_url
        self.assertEqual(self.replicate()["message_id"], "300")
        self.assertEqual(self.posts, 1)
