from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hashlib
import os
import subprocess
import sys
import threading
from unittest.mock import patch

from dse import capsule, catalog, dcf, uploads
from test_operations import OperationFixture


class UploadTests(OperationFixture):
    def setUp(self):
        super().setUp()
        from fastapi.testclient import TestClient
        from dse.api import create_app
        self.headers = {"Authorization": "Bearer " + self.token}
        self.client = self.enterContext(TestClient(create_app(self.settings), headers=self.headers))

    def begin(self, size, key=None, **params):
        return self.client.post("/v1/uploads", params={"total_bytes": size, **params},
                                headers={"Idempotency-Key": key or dcf.uuid7(), "If-None-Match": "*"})

    def session(self, size):
        response = self.begin(size)
        self.assertEqual(response.status_code, 201, response.text)
        return response.json(), response.headers["Location"]

    def put(self, path, index, data):
        return self.client.put(f"{path}/chunks/{index}", content=data,
                               headers={"Content-Type": "application/octet-stream"})

    def stage(self, data):
        session, path = self.session(len(data))
        if data:
            self.assertEqual(self.put(path, 0, data).status_code, 204)
        self.assertEqual(self.client.post(path + "/complete").status_code, 202)
        return session, path

    def stored_chunks(self, session):
        return self.admin.execute("SELECT idx,ciphertext FROM dse.upload_chunks WHERE upload_id=%s ORDER BY idx",
                                  (session["id"],)).fetchall()

    def test_restart_and_out_of_order_round_trip(self):
        from fastapi.testclient import TestClient
        from dse.api import create_app
        first, last = os.urandom(dcf.CHUNK_BYTES), b"confidential final block"
        size, key = len(first) + len(last), dcf.uuid7()
        response = self.begin(size, key)
        self.assertEqual(response.status_code, 201, response.text)
        session, path = response.json(), response.headers["location"]
        self.assertEqual(self.put(path, 1, last).status_code, 204)
        self.assertEqual(self.put(path, 1, last).status_code, 204)
        self.assertEqual(self.put(path, 1, b"x" * len(last)).status_code, 409)
        self.assertEqual(self.client.post(path + "/complete").status_code, 409)
        self.assertEqual(self.begin(size, key).json()["id"], session["id"])
        self.assertEqual(self.begin(size - 1, key).status_code, 409)
        staged = self.stored_chunks(session)
        self.assertEqual(len(staged), 1)
        self.assertNotIn(last, staged[0][1])
        self.client = self.enterContext(TestClient(create_app(self.settings), headers=self.headers))
        self.assertEqual(self.client.get(path).json()["received"], [1])
        self.assertEqual(self.put(path, 0, first).status_code, 204)
        self.assertEqual(list(self.settings.temporary.iterdir()), [])
        self.assertEqual(self.client.post(path + "/complete").status_code, 202)
        self.assertEqual(self.client.post(path + "/complete").status_code, 202)
        self.assertEqual(self.client.delete(path).status_code, 409)
        self.assertTrue(uploads.process_one(self.settings, self.principal))
        status = self.client.get(path).json()
        self.assertEqual((status["state"], status["ordinal"], status["received"]), ("COMMITTED", 1, []))
        self.assertEqual(self.stored_chunks(session), [])
        self.assertEqual(self.client.post(path + "/complete").json()["state"], "COMMITTED")
        url = f"/v1/objects/{status['object_id']}/versions/{status['version_id']}/content"
        self.assertEqual(self.client.get(url).content, first + last)
        self.assertEqual(self.count_events(), 1)

    def test_worker_exit_after_sql_before_acknowledgement(self):
        session, path = self.stage(b"survive a worker crash")
        env = dict(os.environ, DSE_API_CONFIG=str(self.config), DSE_JOB_TEST_DSN=self.principal.dsn)
        program = """import os
from dse import uploads, worker
publish = uploads._publish
def crash(*args):
    publish(*args)
    os._exit(77)
uploads._publish = crash
worker.main(["--once"])
"""
        result = subprocess.run([sys.executable, "-c", program], env=env, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 77, result.stderr)
        candidate = self.store / session["version_id"] / "manifest.json"
        original = candidate.read_bytes()
        self.assertEqual(self.count_events(), 0)
        self.assertEqual(self.client.get(path).json()["received"], [0])
        endpoint = f"/v1/objects/{session['object_id']}/versions/{session['version_id']}/commit"
        for suffix in ("", "-operations"):
            self.assertEqual(self.client.post(endpoint + suffix, headers={
                "If-None-Match": "*", "Idempotency-Key": dcf.uuid7()}).status_code, 409)
        result = subprocess.run([sys.executable, "-m", "dse.worker", "--once"], env=env,
                                capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.client.get(path).json()["state"], "COMMITTED")
        self.assertEqual(candidate.read_bytes(), original)
        self.assertEqual(self.count_events(), 1)
        self.assertEqual(self.stored_chunks(session), [])

    def test_competing_chunk_writers_and_workers(self):
        session, path = self.session(1)
        barrier = threading.Barrier(2)
        def submit(body):
            barrier.wait(timeout=5)
            return self.put(path, 0, body).status_code
        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(submit, [b"a", b"b"]))
        self.assertEqual(sorted(results), [204, 409])
        self.assertEqual(self.client.post(path + "/complete").status_code, 202)
        # Hold the first worker's lock while another worker polls.
        with catalog.connection(self.principal.dsn) as conn:
            job = conn.execute("SELECT dse.next_upload(%s,%s,%s)", uploads.identity(self.principal)).fetchone()[0]
            self.assertEqual(job["id"], session["id"])
            self.assertFalse(uploads.process_one(self.settings, self.principal))
        self.assertTrue(uploads.process_one(self.settings, self.principal))
        dest = self.base / "recovered"
        capsule.recover(self.store, self.principal.keyring, session["object_id"], session["version_id"], dest)
        self.assertEqual(dest.read_bytes(), [b"a", b"b"][results.index(204)])

    def test_limits_lengths_and_cancellation(self):
        self.assertEqual(self.begin(self.settings.max_upload_bytes+1).status_code, 413)
        self.assertEqual(self.begin(-1).status_code, 422)
        session, path = self.session(3)
        self.assertEqual(self.put(path, 1, b"abc").status_code, 422)
        self.assertEqual(self.put(path, 0, b"x").status_code, 422)
        self.assertEqual(self.put(path, 0, iter([b"ab", b"cd"])).status_code, 413)
        self.assertEqual(self.put(path, 0, iter([b"a", b"b"])).status_code, 422)
        self.assertEqual(self.client.put(path + "/chunks/0", content=b"abc").status_code, 415)
        self.assertEqual(self.client.get(path).json()["received"], [])
        self.assertEqual(self.put(path, 0, b"abc").status_code, 204)
        for _ in range(7):
            self.session(0)
        self.assertEqual(self.begin(0).status_code, 429)
        self.assertEqual(self.client.delete(path).json()["state"], "CANCELLED")
        self.assertEqual(self.client.delete(path).status_code, 200)
        self.assertEqual(self.client.post(path + "/complete").status_code, 409)
        self.assertEqual(self.put(path, 0, b"abc").status_code, 409)
        self.assertEqual(self.stored_chunks(session), [])
        self.session(0)

    def test_conditional_updates_and_empty_objects(self):
        session, path = self.stage(b"")
        uploads.process_one(self.settings, self.principal)
        self.assertEqual(self.client.get(path).json()["ordinal"], 1)
        urls = []
        for _ in range(2):
            response = self.client.post("/v1/uploads", params={"object_id": session["object_id"], "total_bytes": 0},
                headers={"If-Match": '"' + session["version_id"] + '"', "Idempotency-Key": dcf.uuid7()})
            self.assertEqual(response.status_code, 201, response.text)
            url = response.headers["location"]
            self.client.post(url + "/complete")
            urls.append(url)
        for _ in urls:
            self.assertTrue(uploads.process_one(self.settings, self.principal))
        winner, loser = [self.client.get(url).json() for url in urls]
        self.assertEqual((winner["ordinal"], loser["error_code"]), (2, "VERSION_CONFLICT"))
        self.assertEqual(self.count_events(), 2)
        self.assertEqual(self.client.get("/v1/objects/" + session["object_id"]).json()["version_id"],
                         winner["version_id"])

    def test_corruption_provenance_and_permission(self):
        session, path = self.stage(b"1234")
        alias = replace(self.principal, id="separate-application")
        self.assertIsNone(uploads.get(alias, session["id"]))
        self.assertIsNone(uploads.request(alias, session["id"], cancel=True))
        self.admin.execute("UPDATE dse.upload_chunks SET ciphertext=set_byte(ciphertext,0,get_byte(ciphertext,0)#1)"
                           " WHERE upload_id=%s", (session["id"],))
        self.assertTrue(uploads.process_one(self.settings, self.principal))
        self.assertEqual(self.client.get(path).json()["error_code"], "INTEGRITY_FAILURE")
        session, path = self.stage(b"")
        capsule.seal_blocks([], self.store, self.principal.keyring, "default", session["object_id"],
                            session["version_id"], upload_id=dcf.uuid7())
        self.assertTrue(uploads.process_one(self.settings, self.principal))
        self.assertEqual(self.client.get(path).json()["error_code"], "INTEGRITY_FAILURE")
        _, path = self.stage(b"x")
        self.assertTrue(uploads.process_one(self.settings, replace(self.principal, actions=frozenset())))
        self.assertEqual(self.client.get(path).json()["error_code"], "POLICY_DENIED")
        self.assertEqual(self.count_events(), 0)

    def test_transient_write_failure_keeps_chunks_until_retry(self):
        session, path = self.stage(b"retry after io error")
        with patch("dse.uploads.capsule.seal_blocks", side_effect=OSError("disk busy")):
            uploads.process_one(self.settings, self.principal)
        status = self.client.get(path).json()
        self.assertEqual((status["state"], status["attempts"], status["received"]), ("READY", 1, [0]))
        self.assertFalse(uploads.process_one(self.settings, self.principal))
        self.admin.execute("UPDATE dse.uploads SET run_after=clock_timestamp() WHERE id=%s",(session["id"],))
        self.assertTrue(uploads.process_one(self.settings, self.principal))
        self.assertEqual(self.client.get(path).json()["attempts"], 2)
        self.assertEqual(self.count_events(), 1)

    def test_failed_download_cleanup_releases_transfer_slot(self):
        session, _ = self.stage(b"recover")
        uploads.process_one(self.settings, self.principal)
        url = f"/v1/objects/{session['object_id']}/versions/{session['version_id']}/content"
        with patch("dse.api.replicas.restore", side_effect=OSError("read failure")), \
             patch("dse.api.shutil.rmtree", side_effect=OSError("cleanup failure")):
            for _ in range(self.settings.max_active_transfers):
                self.assertEqual(self.client.get(url).status_code, 503)
        self.assertEqual(self.client.get(url).content, b"recover")

    def test_whole_file_checksum_is_bound_to_session(self):
        for data, expected_code in ((b"right", None), (b"wrong", "CHECKSUM_MISMATCH")):
            headers = {"Idempotency-Key": dcf.uuid7(), "If-None-Match": "*",
                       "Upload-SHA256": hashlib.sha256(b"right").hexdigest()}
            response = self.client.post("/v1/uploads?total_bytes=5", headers=headers)
            self.assertEqual(response.status_code, 201, response.text)
            path = response.headers["location"]
            changed = dict(headers, **{"Upload-SHA256": "0"*64})
            self.assertEqual(self.client.post("/v1/uploads?total_bytes=5", headers=changed).status_code, 409)
            self.assertEqual(self.put(path, 0, data).status_code, 204)
            self.assertEqual(self.client.post(path + "/complete").status_code, 202)
            self.assertTrue(uploads.process_one(self.settings, self.principal))
            result = self.client.get(path).json()
            self.assertEqual(result["error_code"], expected_code)
            self.assertEqual((self.store / result["version_id"]).exists(), expected_code is None)
        self.assertEqual(self.count_events(), 1)

    def test_malformed_legacy_candidate_returns_storage_error(self):
        record, _, _ = self.sealed()
        (self.store / record["version_id"] / "manifest.json").write_bytes(b'{}')
        url = f"/v1/objects/{record['object_id']}/versions/{record['version_id']}/commit"
        response = self.client.post(url, headers={"If-None-Match": "*"})
        self.assertEqual(response.status_code, 503)
        self.assertEqual(self.count_events(), 0)

    def test_interrupted_http_body_can_be_retried(self):
        import http.client
        import socket
        import time
        import uvicorn
        from dse.api import create_app

        session, path = self.session(1024)
        server = uvicorn.Server(uvicorn.Config(create_app(self.settings), host="127.0.0.1",
                                               port=0, log_level="error", access_log=False))
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 10
            while not server.started and thread.is_alive() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(server.started)
            port = server.servers[0].sockets[0].getsockname()[1]
            url = path + "/chunks/0"
            with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
                head = (f"PUT {url} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {self.token}\r\n"
                        "Content-Type: application/octet-stream\r\nContent-Length: 1024\r\n\r\n")
                sock.sendall(head.encode() + b"x" * 200)
                sock.shutdown(socket.SHUT_WR)
                while sock.recv(4096):
                    pass
            self.assertEqual(self.stored_chunks(session), [])
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            try:
                conn.request("PUT", url, b"y"*1024, {**self.headers,"Content-Type":"application/octet-stream"})
                response = conn.getresponse()
                self.assertEqual(response.status, 204)
                response.read()
            finally:
                conn.close()
        finally:
            server.should_exit = True
            thread.join(timeout=10)
        self.assertFalse(thread.is_alive())
        self.assertEqual(self.client.get(path).json()["received"], [0])

    def test_expiry_deletes_only_stale_open_chunks(self):
        old, old_path = self.session(1)
        self.assertEqual(self.put(old_path, 0, b"x").status_code, 204)
        ready, ready_path = self.stage(b"pending publication")
        fresh, fresh_path = self.session(1)
        locked, locked_path = self.session(1)
        self.admin.execute("UPDATE dse.uploads SET last_activity=clock_timestamp()-interval '2 hours' "
                           "WHERE id IN (%s,%s,%s,%s)", (old["id"], ready["id"], fresh["id"], locked["id"]))
        self.assertEqual(self.put(fresh_path, 0, b"y").status_code, 204)
        with self.admin.transaction():
            self.admin.execute("SELECT id FROM dse.uploads WHERE id=%s FOR UPDATE", (locked["id"],))
            self.assertEqual(uploads.expire_idle(self.principal, 1), 1)
            self.assertEqual(self.client.get(locked_path).json()["state"], "OPEN")
        self.assertEqual(self.client.get(old_path).json()["state"], "EXPIRED")
        self.assertEqual(self.client.get(old_path).json()["error_code"], "UPLOAD_EXPIRED")
        self.assertEqual(self.stored_chunks(old), [])
        self.assertEqual(self.client.get(ready_path).json()["state"], "READY")
        self.assertEqual(self.client.get(fresh_path).json()["state"], "OPEN")
        self.assertEqual(uploads.expire_idle(self.principal, 1), 1)

    def test_worker_entrypoint_applies_configured_expiry(self):
        import json
        session, path = self.session(1)
        self.assertEqual(self.put(path, 0, b"x").status_code, 204)
        self.admin.execute("UPDATE dse.uploads SET last_activity=clock_timestamp()-interval '2 hours' "
                           "WHERE id=%s", (session["id"],))
        config = json.loads(self.config.read_text())
        config["upload_idle_hours"] = 1
        self.config.write_text(json.dumps(config))
        env = dict(os.environ, DSE_API_CONFIG=str(self.config), DSE_JOB_TEST_DSN=self.principal.dsn)
        run = subprocess.run([sys.executable, "-m", "dse.worker", "--once"], env=env,
                             capture_output=True, text=True, timeout=30)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.client.get(path).json()["state"], "EXPIRED")
        self.assertEqual(self.stored_chunks(session), [])
