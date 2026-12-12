"""Resumable, principal-owned uploads with encrypted PostgreSQL staging."""
import hashlib
import hmac
import os
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import capsule, catalog, dcf
from .local import sync_directory


def identity(principal):
    return principal.keyring.tenant, principal.keyring.signer_id, principal.id


def begin(principal, key, obj, parent, namespace, size, expected_hash=None):
    return str(catalog._query("SELECT dse.begin_upload(%s,%s,%s,%s,%s,%s,%s,%s,%s)",
        (*identity(principal), key, obj, parent, namespace, size, expected_hash), dsn=principal.dsn))


def get(principal, sid):
    return catalog._query("SELECT dse.upload_info(%s,%s,%s,%s)",
                          (*identity(principal), sid), dsn=principal.dsn)


def request(principal, sid, *, cancel=False):
    return catalog._query("SELECT dse.request_upload(%s,%s,%s,%s,%s)",
                          (*identity(principal), sid, cancel), dsn=principal.dsn)


def expire_idle(principal, hours):
    return catalog._query("SELECT dse.expire_uploads(%s,%s,%s,%s)", (*identity(principal), hours),
                          dsn=principal.dsn)


def chunk_size(session, index):
    if not 0 <= index < session["chunk_count"]:
        raise IndexError("Chunk index outside session")
    return min(dcf.CHUNK_BYTES, session["total_bytes"] - index * dcf.CHUNK_BYTES)


def staging_cipher(principal, sid):
    # Each session has a distinct staging key independent of the final capsule DEK.
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=UUID(sid).bytes,
               info=b"DSE-upload-staging-key/1" + UUID(principal.keyring.tenant).bytes
               ).derive(principal.keyring.kek)
    return AESGCM(key)


def associated_data(session, index):
    return (b"DSE-upload-chunk/1" + UUID(session["id"]).bytes + UUID(session["version_id"]).bytes
            + index.to_bytes(4, "big") + chunk_size(session, index).to_bytes(4, "big"))


def decrypt(cipher, body, session, index):
    if body is None or len(body) != chunk_size(session, index) + 28:
        raise dcf.InvalidData("Invalid staged chunk length")
    try:
        return cipher.decrypt(body[:12], body[12:], associated_data(session, index))
    except InvalidTag as exc:
        raise dcf.InvalidData("Staged chunk authentication failed") from exc


def put(principal, session, index, data):
    if len(data) != chunk_size(session, index):
        raise ValueError("Chunk size differs from declared upload geometry")
    sid = session["id"]
    cipher = staging_cipher(principal, sid)
    # Every attempt gets a fresh nonce, including conflicting writes to the same index.
    nonce = os.urandom(12)
    body = nonce + cipher.encrypt(nonce, data, associated_data(session, index))
    previous = catalog._query("SELECT dse.put_upload_chunk(%s,%s,%s,%s,%s,%s)",
                              (*identity(principal), sid, index, body), dsn=principal.dsn)
    if previous is not None and not hmac.compare_digest(decrypt(cipher, previous, session, index), data):
        raise catalog.Conflict("Chunk already received with different content")


class ChecksumMismatch(dcf.InvalidData):
    pass


def _blocks(conn, principal, session):
    checksum = hashlib.sha256() if session["expected_hash"] is not None else None
    cipher = staging_cipher(principal, session["id"])
    for index in range(session["chunk_count"]):
        body = conn.execute("SELECT dse.staged_chunk(%s,%s,%s,%s,%s)",
                            (*identity(principal), session["id"], index)).fetchone()[0]
        block = decrypt(cipher, body, session, index)
        if checksum is not None:
            checksum.update(block)
        yield block
    if checksum is not None and not hmac.compare_digest(checksum.hexdigest(), session["expected_hash"]):
        raise ChecksumMismatch("Completed upload differs from expected SHA-256")


def _publish(conn, settings, principal, session):
    sid, obj, version = session["id"], session["object_id"], session["version_id"]
    store = settings.store / principal.keyring.tenant
    if not (store / version).exists():
        capsule.seal_blocks(_blocks(conn, principal, session), store, principal.keyring,
                            session["namespace"], obj, version, upload_id=sid)
    # A previous worker may have published the directory and lost its transaction.
    # Only adopt a fully authenticated capsule signed for this exact session.
    manifest, wrapped = capsule.catalog_material(store, principal.keyring, obj, version)
    if (manifest["extensions"].get("dse.upload_id") != sid or manifest["namespace"] != session["namespace"]
            or manifest["media"]["logical_size"] != str(session["total_bytes"])):
        raise dcf.InvalidData("Sealed capsule does not match upload")
    sync_directory(store)
    payload = dcf.canonical(manifest)
    conn.execute("SELECT dse.finish_upload(%s,%s,%s,%s,%s::jsonb,%s,%s,%s)",
                 (*identity(principal), sid, payload.decode(), dcf.digest(payload), wrapped, str(store.resolve())))


def process_one(settings, principal):
    # The row lock is owned by this connection. A process exit rolls back every
    # catalog mutation and makes the session immediately available to another worker.
    with catalog.connection(principal.dsn) as conn:
        session = conn.execute("SELECT dse.next_upload(%s,%s,%s)", identity(principal)).fetchone()[0]
        if session is None:
            return False
        retry = False
        if not principal.allows("write", session["namespace"]):
            error = "POLICY_DENIED"
        else:
            try:
                with catalog.database_errors(), conn.transaction():
                    _publish(conn, settings, principal, session)
                return True
            except ChecksumMismatch:
                error = "CHECKSUM_MISMATCH"
            except catalog.Conflict:
                error = "VERSION_CONFLICT"
            except (dcf.InvalidData, KeyError, TypeError, FileNotFoundError):
                error = "INTEGRITY_FAILURE"
            except (ValueError, OSError):
                error, retry = "TRANSIENT_STORAGE_ERROR", True
        conn.execute("SELECT dse.upload_failure(%s,%s,%s,%s,%s,%s)",
                     (*identity(principal), session["id"], error, retry))
        return True
