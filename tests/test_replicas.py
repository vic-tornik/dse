from dataclasses import replace
import json
import os
import subprocess
import sys
from unittest.mock import patch

from dse import catalog, replicas
from dse.access import Settings
from test_operations import OperationFixture


class ReplicaFixture(OperationFixture):
    def prepare(self):
        self.replica_root = self.base / "replica"
        self.settings = replace(self.settings, replica_roots=(self.replica_root,))
        record, _, _ = self.sealed()
        catalog.commit(self.store, self.principal.keyring, record["object_id"], record["version_id"],
                       "none", dsn=self.principal.dsn)
        self.obj, self.ver = record["object_id"], record["version_id"]
        self.target = self.replica_root / self.principal.keyring.tenant / self.ver

    def copy(self):
        return replicas.replicate(self.settings, self.principal, self.obj, self.ver, self.replica_root)

class ReplicaTests(ReplicaFixture):
    def test_identical_replica_and_download_fallback(self):
        from fastapi.testclient import TestClient
        from dse.api import create_app
        self.prepare()
        first = self.copy()
        self.assertEqual(first, self.copy())
        for original in (self.store / self.ver).rglob("*"):
            if original.is_file():
                self.assertEqual(original.read_bytes(),
                                 (self.target / original.relative_to(self.store / self.ver)).read_bytes())
        (self.store / self.ver / "chunks/00000000.bin").unlink()
        headers = {"Authorization": "Bearer " + self.token}
        url = f"/v1/objects/{self.obj}/versions/{self.ver}/content"
        with TestClient(create_app(self.settings)) as client:
            response = client.get(url, headers=headers)
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.content, b"durable")
            self.assertEqual(client.post(url.removesuffix("/content") + "/verify",
                                         headers=headers).json()["state"], "MISSING")
            (self.target / "chunks/00000000.bin").write_bytes(b"bad")
            self.assertEqual(client.get(url, headers=headers).status_code, 503)
        self.assertEqual(list(self.settings.temporary.iterdir()), [])

    def test_unapproved_and_removed_roots_are_excluded(self):
        from fastapi.testclient import TestClient
        from dse.api import create_app
        self.prepare()
        with self.assertRaises(PermissionError):
            replicas.replicate(self.settings, self.principal, self.obj, self.ver, self.base / "unapproved")
        self.copy()
        (self.store / self.ver / "chunks/00000000.bin").write_bytes(b"bad")
        with TestClient(create_app(replace(self.settings, replica_roots=()))) as client:
            response = client.get(f"/v1/objects/{self.obj}/versions/{self.ver}/content",
                                  headers={"Authorization": "Bearer " + self.token})
            self.assertEqual(response.status_code, 503)
        readonly = replace(self.principal, actions=frozenset({"read"}))
        with self.assertRaises(PermissionError):
            replicas.replicate(self.settings, readonly, self.obj, self.ver, self.replica_root)

    def test_interruption_cleanup_and_catalog_retry(self):
        self.prepare()
        with patch("dse.replicas.LocalChunks.put", side_effect=OSError("disk failure")):
            with self.assertRaises(OSError):
                self.copy()
        self.assertFalse(self.target.exists())
        self.assertEqual(list(self.target.parent.iterdir()), [])
        original_query = catalog._query

        def fail_register(sql, params, **kwargs):
            if "register_replica" in sql:
                raise ValueError("database unavailable")
            return original_query(sql, params, **kwargs)

        with patch.object(catalog, "_query", side_effect=fail_register):
            with self.assertRaises(ValueError):
                self.copy()
        self.assertTrue(self.target.exists())
        saved = (self.target / "manifest.json").read_bytes()
        self.copy()
        self.assertEqual((self.target / "manifest.json").read_bytes(), saved)
        (self.target / "chunks/00000000.bin").write_bytes(b"bad")
        with self.assertRaises(ValueError):
            self.copy()
        self.assertEqual((self.target / "chunks/00000000.bin").read_bytes(), b"bad")

    def test_cli_and_configuration(self):
        self.prepare()
        config = json.loads(self.config.read_text())
        config["replica_roots"] = [str(self.replica_root)]
        self.config.write_text(json.dumps(config))
        run = subprocess.run([sys.executable, "-m", "dse.replicas", "--principal", self.principal.id,
            "--object", self.obj, "--version", self.ver, "--destination", str(self.replica_root)],
            env=dict(os.environ, DSE_API_CONFIG=str(self.config), DSE_JOB_TEST_DSN=self.principal.dsn),
            text=True, capture_output=True, timeout=30)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(json.loads(run.stdout)["state"], "REPLICA_VERIFIED")
        config["replica_roots"] = ["store/subdirectory"]
        self.config.write_text(json.dumps(config))
        with patch.dict(os.environ, {"DSE_JOB_TEST_DSN": self.principal.dsn}):
            with self.assertRaises(ValueError):
                Settings.load(self.config)
