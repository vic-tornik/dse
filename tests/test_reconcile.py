from dataclasses import replace
import json
import os
import subprocess
import sys

from dse import capsule, catalog, dcf
from dse.reconcile import inventory, scan, verify
from test_operations import OperationFixture


class ReconciliationTests(OperationFixture):
    def commit_one(self, data=b"healthy"):
        record, _, _ = self.sealed(data)
        catalog.commit(self.store, self.principal.keyring, record["object_id"], record["version_id"],
                       "none", dsn=self.principal.dsn)
        return record

    def cli(self, expected):
        result = subprocess.run([sys.executable, "-m", "dse.reconcile", "--principal", self.principal.id],
            env=dict(os.environ, DSE_API_CONFIG=str(self.config), DSE_JOB_TEST_DSN=self.principal.dsn),
            capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, expected, result.stderr)
        return [json.loads(line) for line in result.stdout.splitlines()]

    def test_health_missing_corruption_and_cli(self):
        record = self.commit_one()
        self.assertEqual(self.cli(0)[0]["state"], "VERIFIED")
        chunk = self.store / record["version_id"] / "chunks/00000000.bin"
        original = chunk.read_bytes()
        chunk.unlink()
        self.assertEqual(list(scan(self.settings, self.principal))[0]["state"], "MISSING")
        chunk.write_bytes(b"corrupt")
        self.assertEqual(self.cli(2)[0]["state"], "CORRUPT")
        self.assertEqual(chunk.read_bytes(), b"corrupt")
        chunk.write_bytes(original)
        self.assertEqual(list(scan(self.settings, self.principal))[0]["state"], "VERIFIED")
        states = self.admin.execute("SELECT state FROM dse.verification_events WHERE tenant_id=%s ORDER BY checked_at",
                                    (self.principal.keyring.tenant,)).fetchall()
        self.assertEqual([r[0] for r in states], ["VERIFIED", "MISSING", "CORRUPT", "VERIFIED"])

    def test_pagination_namespace_filter_and_placement(self):
        self.commit_one(b"one")
        self.commit_one(b"two")
        source = self.base / "private"
        source.write_bytes(b"secret")
        private = capsule.seal(source, self.store, self.principal.keyring, "private")
        catalog.commit(self.store, self.principal.keyring, private["object_id"], private["version_id"],
                       "none", dsn=self.principal.dsn)
        first = list(scan(self.settings, self.principal, 1))
        self.assertTrue(first[-1]["truncated"])
        summary = first[-1]
        second = list(scan(self.settings, self.principal, 1, summary["after_object"], summary["after_version"]))
        self.assertFalse(second[-1]["truncated"])
        self.assertNotEqual(first[0]["version_id"], second[0]["version_id"])
        self.assertNotIn(private["version_id"], [first[0]["version_id"], second[0]["version_id"]])
        record = catalog.describe(self.principal.keyring, first[0]["object_id"],
                                   first[0]["version_id"], dsn=self.principal.dsn)
        record.update(object_id=first[0]["object_id"], version_id=first[0]["version_id"], namespace="default")
        moved = replace(self.settings, store=self.base / "another-root")
        self.assertEqual(verify(moved, self.principal, record)["state"], "UNAVAILABLE")
        with self.assertRaises(PermissionError):
            list(scan(self.settings, replace(self.principal, actions=frozenset({"write"}))))

    def test_inventory_preserves_candidates_and_active_staging(self):
        committed = self.commit_one()
        pending, _, _ = self.sealed(b"pending")
        staging = self.store / ".stage-active"
        staging.mkdir()
        marker = staging / "still-writing"
        marker.write_bytes(b"active")
        rows = list(inventory(self.settings, self.principal))
        candidates = [r for r in rows if r.get("state") == "UNCOMMITTED_AT_CHECK"]
        self.assertEqual([r["version_id"] for r in candidates], [pending["version_id"]])
        self.assertTrue(any(r.get("state") == "STAGING_DIRECTORY" for r in rows))
        self.assertTrue((self.store / committed["version_id"]).exists())
        self.assertEqual(marker.read_bytes(), b"active")
        self.assertIsNone(catalog.describe(self.principal.keyring, pending["object_id"],
                                          pending["version_id"], dsn=self.principal.dsn))
