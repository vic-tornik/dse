"""Authenticated local DSE service. Start with uvicorn dse.api:create_app --factory."""
import asyncio
from contextlib import asynccontextmanager
import os
import re
from pathlib import Path
import shutil
import tempfile
from uuid import UUID

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from . import capsule, catalog, dcf, operations, reconcile, replicas, uploads
from .access import Settings


def create_app(settings=None):
    settings = settings or Settings.load(os.environ["DSE_API_CONFIG"])
    settings.store.mkdir(mode=0o700, parents=True, exist_ok=True)
    settings.temporary.mkdir(mode=0o700, parents=True, exist_ok=True)
    app = FastAPI(title="DSE Local Service", version="0.8.0")
    bearer = HTTPBearer(auto_error=False)
    transfers = asyncio.Semaphore(settings.max_active_transfers)

    @app.middleware("http")
    async def private_responses(request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    def authenticate(credential: HTTPAuthorizationCredentials | None = Depends(bearer)):
        principal = settings.authenticate(credential.credentials) if credential else None
        if principal is None:
            raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate": "Bearer"})
        return principal

    def authorize(principal, action, namespace):
        if not principal.allows(action, namespace):
            raise HTTPException(403, "Operation denied")

    def identifier(value):
        try:
            return dcf.identifier(str(value), 7)
        except ValueError as exc:
            raise HTTPException(422, "Expected a UUIDv7 identifier") from exc

    def store_for(principal):
        return settings.store / principal.keyring.tenant

    def expected_parent(if_match, if_none_match):
        if if_match is not None and if_none_match is not None:
            raise HTTPException(400, "Use one precondition header")
        if if_none_match == "*":
            return "none"
        if if_match is not None and len(if_match) == 38 and if_match[0] == if_match[-1] == '"':
            return identifier(if_match[1:-1])
        raise HTTPException(428, 'Supply If-None-Match: * or If-Match: "version-uuid"')

    def candidate(principal, obj, ver):
        if "write" not in principal.actions:
            raise HTTPException(403, "Operation denied")
        try:
            manifest = capsule.verified_manifest(store_for(principal) / ver, ver, principal.keyring, obj)
        except FileNotFoundError as exc:
            raise HTTPException(404, "Sealed version unavailable") from exc
        except (dcf.InvalidData, KeyError, TypeError, RecursionError) as exc:
            raise HTTPException(503, "Sealed version failed verification") from exc
        authorize(principal, "write", manifest["namespace"])
        if "dse.upload_id" in manifest["extensions"]:
            raise HTTPException(409, "Use the upload session to publish this version")
        return manifest

    def lookup(principal, obj, version=None):
        record = catalog.describe(principal.keyring, obj, version, dsn=principal.dsn)
        if record is None:
            raise HTTPException(404, "Object version unavailable")
        return record

    @asynccontextmanager
    async def transfer():
        if transfers.locked():
            raise HTTPException(429, "Transfer limit reached", headers={"Retry-After": "1"})
        async with transfers:
            yield

    @app.exception_handler(ClientDisconnect)
    async def incomplete_request(request, exc):
        return JSONResponse({"detail": "Request body interrupted"}, status_code=400)

    @app.exception_handler(ValueError)
    async def catalog_error(request, exc):
        return JSONResponse({"detail": "Storage operation failed"}, status_code=503)

    @app.exception_handler(OSError)
    async def storage_error(request, exc):
        return JSONResponse({"detail": "Storage unavailable"}, status_code=503)

    @app.get("/health/live")
    def live():
        return {"status": "live"}

    @app.get("/health/ready")
    def ready(principal=Depends(authenticate)):
        catalog.head(principal.keyring, dcf.uuid7(), dsn=principal.dsn)
        return {"status": "ready"}

    async def seal_upload(request, principal, namespace, obj=None):
        authorize(principal, "write", namespace)
        if request.headers.get("content-type", "").split(";")[0].lower() != "application/octet-stream":
            raise HTTPException(415, "Send application/octet-stream")
        length = request.headers.get("content-length")
        if length is not None:
            try:
                size = int(length)
            except ValueError as exc:
                raise HTTPException(400, "Invalid content length") from exc
            if size < 0 or size > settings.max_upload_bytes:
                raise HTTPException(413, "Upload exceeds byte limit")
        async with transfer():
            with tempfile.TemporaryDirectory(dir=settings.temporary) as folder:
                source = Path(folder) / "upload"
                count = 0
                with source.open("xb") as stream:
                    async for block in request.stream():
                        count += len(block)
                        if count > settings.max_upload_bytes:
                            raise HTTPException(413, "Upload exceeds byte limit")
                        await run_in_threadpool(stream.write, block)
                result = await run_in_threadpool(capsule.seal, source, store_for(principal),
                                                 principal.keyring, namespace, obj)
        return JSONResponse({**result, "state": "SEALED"}, status_code=201)

    @app.post("/v1/uploads", status_code=201, summary="Open or resume an encrypted upload session")
    def begin_upload(total_bytes: int, idempotency_key: str = Header(),
                     upload_sha256: str | None = Header(default=None),
                     object_id: UUID | None = None, namespace: str | None = None,
                     if_match: str | None = Header(default=None),
                     if_none_match: str | None = Header(default=None), principal=Depends(authenticate)):
        if "write" not in principal.actions:
            raise HTTPException(403, "Operation denied")
        key = identifier(idempotency_key)
        if upload_sha256 is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", upload_sha256):
            raise HTTPException(422, "Upload-SHA256 must contain 64 hexadecimal digits")
        checksum = bytes.fromhex(upload_sha256) if upload_sha256 is not None else None
        if total_bytes < 0:
            raise HTTPException(422, "Negative upload length")
        if total_bytes > settings.max_upload_bytes:
            raise HTTPException(413, "Upload exceeds byte limit")
        expected = expected_parent(if_match, if_none_match)
        obj = identifier(object_id) if object_id is not None else None
        parent = None if expected == "none" else expected
        if (obj is None) != (parent is None):
            raise HTTPException(400, "Use If-None-Match for creation or an object ID and If-Match for update")
        if obj is not None:
            existing_ns = lookup(principal, obj)["manifest"]["namespace"]
            authorize(principal, "write", existing_ns)
            if namespace is not None and namespace != existing_ns:
                raise HTTPException(409, "Object namespace differs")
            namespace = existing_ns
        elif namespace is None:
            namespace = "default"
        authorize(principal, "write", namespace)
        try:
            sid = uploads.begin(principal, key, obj, parent, namespace, total_bytes, checksum)
        except catalog.IdempotencyConflict as exc:
            raise HTTPException(409, "Session key reused with different inputs") from exc
        except catalog.SessionLimit as exc:
            raise HTTPException(429, "Active upload session limit reached") from exc
        return JSONResponse(uploads.get(principal, sid), status_code=201,
                            headers={"Location": "/v1/uploads/" + sid})

    def owned_upload(principal, sid):
        if "write" not in principal.actions:
            raise HTTPException(403, "Operation denied")
        session = uploads.get(principal, sid)
        if session is None:
            raise HTTPException(404, "Upload unavailable")
        authorize(principal, "write", session["namespace"])
        return session

    @app.get("/v1/uploads/{upload_id}")
    def upload_status(upload_id: UUID, principal=Depends(authenticate)):
        return owned_upload(principal, identifier(upload_id))

    @app.put("/v1/uploads/{upload_id}/chunks/{index}", status_code=204,
             summary="Write or replay one fixed-size upload chunk", response_class=Response,
             openapi_extra={"requestBody": {"required": True, "content": {
                 "application/octet-stream": {"schema": {"type": "string", "format": "binary"}}}}})
    async def upload_chunk(upload_id: UUID, index: int, request: Request, principal=Depends(authenticate)):
        sid = identifier(upload_id)
        async with transfer():
            session = await run_in_threadpool(owned_upload, principal, sid)
            if session["state"] != "OPEN":
                raise HTTPException(409, "Upload is closed")
            try:
                size = uploads.chunk_size(session, index)
            except IndexError as exc:
                raise HTTPException(422, "Chunk index outside session") from exc
            if request.headers.get("content-type", "").partition(";")[0].lower() != "application/octet-stream":
                raise HTTPException(415, "Send application/octet-stream")
            length = request.headers.get("content-length")
            if length is not None and length != str(size):
                raise HTTPException(422, "Chunk length differs from expected size")
            body = bytearray()
            async for block in request.stream():
                if len(body) + len(block) > size:
                    raise HTTPException(413, "Chunk exceeds expected size")
                body.extend(block)
            if len(body) != size:
                raise HTTPException(422, "Chunk is incomplete")
            try:
                await run_in_threadpool(uploads.put, principal, session, index, bytes(body))
            except catalog.Conflict as exc:
                raise HTTPException(409, str(exc)) from exc
        return Response(status_code=204)

    def transition_upload(principal, sid, cancel=False):
        owned_upload(principal, sid)
        try:
            state = uploads.request(principal, sid, cancel=cancel)
        except catalog.Conflict as exc:
            raise HTTPException(409, str(exc)) from exc
        return JSONResponse({"id": sid, "state": state}, status_code=202 if state == "READY" else 200,
                            headers={"Location": "/v1/uploads/" + sid})

    @app.post("/v1/uploads/{upload_id}/complete", status_code=202)
    def complete_upload(upload_id: UUID, principal=Depends(authenticate)):
        return transition_upload(principal, identifier(upload_id))

    @app.delete("/v1/uploads/{upload_id}")
    def cancel_upload(upload_id: UUID, principal=Depends(authenticate)):
        return transition_upload(principal, identifier(upload_id), cancel=True)

    @app.post("/v1/objects", summary="Seal a new object without publishing it",
              openapi_extra={"requestBody": {"required": True, "content": {
                  "application/octet-stream": {"schema": {"type": "string", "format": "binary"}}}}})
    async def create(request: Request, namespace: str = "default", principal=Depends(authenticate)):
        return await seal_upload(request, principal, namespace)

    @app.put("/v1/objects/{object_id}", summary="Seal a candidate version without publishing it",
             openapi_extra={"requestBody": {"required": True, "content": {
                 "application/octet-stream": {"schema": {"type": "string", "format": "binary"}}}}})
    async def update(object_id: UUID, request: Request, principal=Depends(authenticate)):
        obj = identifier(object_id)
        if "write" not in principal.actions:
            raise HTTPException(403, "Operation denied")
        record = await run_in_threadpool(lookup, principal, obj)
        return await seal_upload(request, principal, record["manifest"]["namespace"], obj)

    @app.post("/v1/objects/{object_id}/versions/{version_id}/commit")
    async def commit(object_id: UUID, version_id: UUID,
                     if_match: str | None = Header(default=None),
                     if_none_match: str | None = Header(default=None), principal=Depends(authenticate)):
        obj, ver = identifier(object_id), identifier(version_id)
        if "write" not in principal.actions:
            raise HTTPException(403, "Operation denied")
        expected = expected_parent(if_match, if_none_match)
        async with transfer():
            await run_in_threadpool(candidate, principal, obj, ver)
            try:
                receipt = await run_in_threadpool(catalog.commit, store_for(principal),
                                                  principal.keyring, obj, ver, expected, dsn=principal.dsn)
            except catalog.Conflict as exc:
                raise HTTPException(412, "Version precondition failed") from exc
        return JSONResponse({**receipt, "state": "COMMITTED"}, headers={"ETag": '"' + ver + '"'})

    @app.post("/v1/objects/{object_id}/versions/{version_id}/commit-operations", status_code=202)
    async def enqueue_commit(object_id: UUID, version_id: UUID,
                             idempotency_key: str = Header(),
                             if_match: str | None = Header(default=None),
                             if_none_match: str | None = Header(default=None), principal=Depends(authenticate)):
        obj, ver = identifier(object_id), identifier(version_id)
        if "write" not in principal.actions:
            raise HTTPException(403, "Operation denied")
        key = identifier(idempotency_key)
        expected = expected_parent(if_match, if_none_match)
        async with transfer():
            manifest = await run_in_threadpool(candidate, principal, obj, ver)
            try:
                operation_id = await run_in_threadpool(operations.enqueue, principal, key, manifest, expected)
            except catalog.IdempotencyConflict as exc:
                raise HTTPException(409, "Idempotency key reused with different inputs") from exc
        return JSONResponse({"operation_id": operation_id}, status_code=202,
                            headers={"Location": "/v1/operations/" + operation_id})

    @app.get("/v1/operations/{operation_id}")
    def operation_status(operation_id: UUID, principal=Depends(authenticate)):
        result = operations.get(principal, identifier(operation_id))
        if result is None:
            raise HTTPException(404, "Operation unavailable")
        if not (principal.allows("read", result["namespace"]) or principal.allows("write", result["namespace"])):
            raise HTTPException(403, "Operation denied")
        return {"operation_id": result["id"], "state": result["state"], "attempts": result["attempts"],
                "error_code": result["error_code"], "result": result["result"]}

    def metadata(principal, obj, version=None):
        if "read" not in principal.actions:
            raise HTTPException(403, "Operation denied")
        record = lookup(principal, obj, version)
        authorize(principal, "read", record["manifest"]["namespace"])
        return record

    @app.get("/v1/objects/{object_id}")
    def describe(object_id: UUID, principal=Depends(authenticate)):
        record = metadata(principal, identifier(object_id))
        manifest = record["manifest"]
        return JSONResponse({"object_id": manifest["object_id"], "version_id": manifest["version_id"],
                             "namespace": manifest["namespace"], "bytes": int(manifest["media"]["logical_size"]),
                             "ordinal": record["ordinal"]}, headers={"ETag": '"' + manifest["version_id"] + '"'})

    @app.post("/v1/objects/{object_id}/versions/{version_id}/verify")
    async def verify_version(object_id: UUID, version_id: UUID, principal=Depends(authenticate)):
        obj, ver = identifier(object_id), identifier(version_id)
        async with transfer():
            record = await run_in_threadpool(metadata, principal, obj, ver)
            manifest = record["manifest"]
            check = {"object_id": obj, "version_id": ver, "namespace": manifest["namespace"],
                     "store_root": record["store_root"], "manifest_digest": record["manifest_digest"]}
            return await run_in_threadpool(reconcile.verify, settings, principal, check)

    @app.get("/v1/objects/{object_id}/versions/{version_id}/content")
    async def content(object_id: UUID, version_id: UUID, principal=Depends(authenticate)):
        obj, ver = identifier(object_id), identifier(version_id)
        if transfers.locked():
            raise HTTPException(429, "Transfer limit reached", headers={"Retry-After": "1"})
        await transfers.acquire()
        folder = None
        try:
            record = await run_in_threadpool(metadata, principal, obj, ver)
            folder = Path(tempfile.mkdtemp(dir=settings.temporary))
            destination = folder / "content"
            await run_in_threadpool(replicas.restore, settings, principal, obj, ver, record, destination)
        except BaseException:
            try:
                if folder is not None:
                    shutil.rmtree(folder)
            finally:
                transfers.release()
            raise
        return TemporaryDownload(destination, folder, transfers.release,
                                 headers={"ETag": '"' + ver + '"', "Cache-Control": "no-store",
                                          "X-Content-Type-Options": "nosniff"})

    return app


class TemporaryDownload(FileResponse):
    def __init__(self, path, directory, release, **kwargs):
        super().__init__(path, media_type="application/octet-stream", filename="content.bin", **kwargs)
        self.directory = directory
        self.release = release

    async def __call__(self, scope, receive, send):
        try:
            await super().__call__(scope, receive, send)
        finally:
            try:
                shutil.rmtree(self.directory)
            finally:
                self.release()
