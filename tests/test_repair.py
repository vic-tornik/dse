from dataclasses import replace
import json
import os
import subprocess
import sys
from unittest.mock import patch

from dse import catalog, dcf, replicas
from dse.repair import repair, replace_bytes
from dse.local import exclusive_lock
from test_replicas import ReplicaFixture


class RepairTests(ReplicaFixture):
    def damage(self):
        self.prepare()
        self.copy()
        self.primary = self.store / self.ver
        (self.primary / "manifest.json").write_bytes(b"broken manifest")
        (self.primary / "chunks/00000000.bin").write_bytes(b"broken chunk")

    def test_repair_evidence_and_concurrent_download(self):
        from fastapi.testclient import TestClient
        from dse.api import create_app
        self.damage()
        repair_id = dcf.uuid7()
        with TestClient(create_app(self.settings)) as client:
            def replace_with_read(path, body):
                replace_bytes(path, body)
                response = client.get(f"/v1/objects/{self.obj}/versions/{self.ver}/content",
                                      headers={"Authorization": "Bearer " + self.token})
                self.assertEqual(response.status_code, 200, response.text)
                self.assertEqual(response.content, b"durable")
            with patch("dse.repair.replace_bytes", side_effect=replace_with_read):
                receipt = repair(self.settings, self.principal, self.obj, self.ver, repair_id)
        self.assertEqual(receipt["repaired_files"], 2)
        self.assertEqual(repair(self.settings, self.principal, self.obj, self.ver, repair_id), receipt)
        originals = self.store / (".repair-" + repair_id) / "originals"
        self.assertEqual((originals / "manifest.json").read_bytes(), b"broken manifest")
        self.assertEqual((originals / "chunks/00000000.bin").read_bytes(), b"broken chunk")
        count = self.admin.execute("SELECT count(*) FROM dse.repair_events WHERE tenant_id=%s",
                                  (self.principal.keyring.tenant,)).fetchone()[0]
        self.assertEqual(count, 1)

    def test_resume_after_partial_replacement(self):
        self.damage()
        repair_id = dcf.uuid7()
        def fail_chunk(path, body):
            if path.name.endswith(".bin"):
                raise OSError("interrupted")
            replace_bytes(path, body)
        with patch("dse.repair.replace_bytes", side_effect=fail_chunk):
            with self.assertRaises(OSError):
                repair(self.settings, self.principal, self.obj, self.ver, repair_id)
        self.assertEqual((self.primary / "chunks/00000000.bin").read_bytes(), b"broken chunk")
        receipt = repair(self.settings, self.principal, self.obj, self.ver, repair_id)
        self.assertEqual(receipt["repaired_files"], 2)
        record = catalog.describe(self.principal.keyring, self.obj, self.ver, dsn=self.principal.dsn)
        replicas.verify_source(self.store, self.principal, self.obj, self.ver, record["manifest_digest"])

    def test_permissions_lock_and_no_healthy_copy(self):
        self.damage()
        with self.assertRaises(PermissionError):
            repair(self.settings, replace(self.principal, actions=frozenset({"read"})), self.obj, self.ver)
        with exclusive_lock(self.store / (".repair-lock-" + self.ver)):
            with self.assertRaises(OSError):
                repair(self.settings, self.principal, self.obj, self.ver)
        (self.target / "chunks/00000000.bin").write_bytes(b"broken replica")
        with self.assertRaises(ValueError):
            repair(self.settings, self.principal, self.obj, self.ver)
        self.assertEqual((self.primary / "manifest.json").read_bytes(), b"broken manifest")
        self.assertEqual((self.primary / "chunks/00000000.bin").read_bytes(), b"broken chunk")

    def test_cli_and_retry_after_audit_failure(self):
        self.damage()
        repair_id = dcf.uuid7()
        query = catalog._query
        def fail_audit(sql, params, **kwargs):
            if "record_repair" in sql:
                raise ValueError("database unavailable")
            return query(sql, params, **kwargs)
        with patch.object(catalog, "_query", side_effect=fail_audit):
            with self.assertRaises(ValueError):
                repair(self.settings, self.principal, self.obj, self.ver, repair_id)
        config = json.loads(self.config.read_text())
        config["replica_roots"] = [str(self.replica_root)]
        self.config.write_text(json.dumps(config))
        result = subprocess.run([sys.executable, "-m", "dse.repair", "--principal", self.principal.id,
            "--object", self.obj, "--version", self.ver, "--repair-id", repair_id],
            env=dict(os.environ, DSE_API_CONFIG=str(self.config), DSE_JOB_TEST_DSN=self.principal.dsn),
            text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["repaired_files"], 2)

    def test_reconstruct_missing_primary_directory(self):
        self.prepare()
        self.copy()
        (self.store / self.ver).rename(self.base / "offline-primary")
        receipt = repair(self.settings, self.principal, self.obj, self.ver)
        self.assertEqual(receipt["repaired_files"], 3)
        record = catalog.describe(self.principal.keyring, self.obj, self.ver, dsn=self.principal.dsn)
        replicas.verify_source(self.store, self.principal, self.obj, self.ver, record["manifest_digest"])
        self.assertEqual(catalog.head(self.principal.keyring, self.obj,
                                     dsn=self.principal.dsn)["current_version_id"], self.ver)
