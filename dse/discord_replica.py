"""Publish and restore optional, catalog-registered Discord ciphertext replicas."""
import argparse
from io import BytesIO
import json
import os
from pathlib import Path
import sys
import tempfile
from uuid import UUID
from zipfile import BadZipFile, ZIP_STORED, ZipFile, ZipInfo

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import capsule, catalog, dcf, replicas
from .access import Settings
from .discord_transport import DiscordError, DiscordTransport, MAX_BUNDLE, UploadRejected, snowflake
from .local import LocalChunks


BUNDLE_DOMAIN = b"DSE-Discord-replica/1"
ENVELOPE_BYTES = 28  # 12-byte nonce and 16-byte authentication tag


def _bundle_cipher(principal, obj, ver):
    keys = principal.keyring
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=UUID(ver).bytes,
               info=BUNDLE_DOMAIN + UUID(keys.tenant).bytes + UUID(obj).bytes).derive(keys.kek)
    return AESGCM(key)


class PendingReplica(DiscordError):
    pass


def _pack(root, obj, ver, principal, record):
    manifest = replicas.verify_source(root, principal, obj, ver, record["manifest_digest"])
    directory = root / ver
    buffer = BytesIO()
    with ZipFile(buffer, "w", compression=ZIP_STORED) as archive:
        archive.writestr(ZipInfo("manifest.json"), dcf.canonical(manifest))
        envelope = dcf.read_json(directory / "envelope.json", 1024)
        archive.writestr(ZipInfo("envelope.json"), dcf.canonical(envelope))
        chunks = LocalChunks(directory / "chunks")
        for row in manifest["chunks"]:
            index = row["index"]
            data = chunks.get(index, row["stored_bytes"], dcf.dec(row["ciphertext_sha256"], 32))
            archive.writestr(ZipInfo(f"chunks/{index:08x}.bin"), data)
    if buffer.tell() > MAX_BUNDLE - ENVELOPE_BYTES:
        raise ValueError("Capsule with metadata exceeds the 8 MiB replica limit")
    nonce = os.urandom(12)
    return nonce + _bundle_cipher(principal, obj, ver).encrypt(nonce, buffer.getvalue(), BUNDLE_DOMAIN)


def _unpack(body, directory, manifest):
    if not 0 < len(body) <= MAX_BUNDLE:
        raise dcf.InvalidData("Invalid replica bundle size")
    limits = {"manifest.json": dcf.MAX_MANIFEST, "envelope.json": 1024}
    for row in manifest["chunks"]:
        limits[f"chunks/{row['index']:08x}.bin"] = row["stored_bytes"]
    try:
        with ZipFile(BytesIO(body)) as archive:
            members = archive.infolist()
            if len(members) != len(limits) or {m.filename for m in members} != limits.keys():
                raise dcf.InvalidData("Unexpected replica bundle layout")
            (directory / "chunks").mkdir(parents=True)
            for member in members:
                limit = limits[member.filename]
                if (member.compress_type != ZIP_STORED or member.flag_bits & 1
                        or not 0 < member.file_size <= limit or member.compress_size != member.file_size):
                    raise dcf.InvalidData("Invalid replica bundle entry")
                with archive.open(member) as stream:
                    data = stream.read(limit + 1)
                if len(data) != member.file_size:
                    raise dcf.InvalidData("Incomplete replica bundle entry")
                (directory / member.filename).write_bytes(data)
    except (BadZipFile, RuntimeError, NotImplementedError) as exc:
        raise dcf.InvalidData("Malformed replica bundle") from exc


def _params(settings, principal, obj, ver):
    if settings.discord is None:
        raise ValueError("Configure a Discord replica target first")
    return (principal.keyring.tenant, principal.keyring.signer_id, dcf.identifier(obj, 7),
            dcf.identifier(ver, 7), settings.discord.channel_id)


def _receipt(principal, params):
    return catalog._query("SELECT dse.discord_replica(%s,%s,%s,%s,%s)", params, dsn=principal.dsn)


def _check_bundle(settings, principal, obj, ver, record, body, destination=None):
    try:
        archive = _bundle_cipher(principal, obj, ver).decrypt(body[:12], body[12:], BUNDLE_DOMAIN)
    except (InvalidTag, ValueError) as exc:
        raise dcf.InvalidData("Discord bundle authentication failed") from exc
    settings.temporary.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="discord-", dir=settings.temporary) as folder:
        root = Path(folder)
        _unpack(archive, root / ver, record["manifest"])
        replicas.verify_source(root, principal, obj, ver, record["manifest_digest"])
        if destination is not None:
            return capsule.recover(root, principal.keyring, obj, ver, destination)
    return None


def restore(settings, principal, obj, ver, record, destination):
    if not principal.allows("read", record["manifest"]["namespace"]):
        raise PermissionError("Restore denied")
    receipt = _receipt(principal, _params(settings, principal, obj, ver))
    if receipt is None or receipt["attachment_id"] is None:
        raise dcf.InvalidData("No verified Discord replica registered")
    with DiscordTransport(settings.discord) as transport:
        _, body = transport.fetch(receipt["message_id"], receipt["digest"], receipt["size"],
                                  receipt["attachment_id"])
    return _check_bundle(settings, principal, obj, ver, record, body, destination)


def _bundle_from_local(settings, principal, obj, ver, record):
    # Reject oversized versions before opening or verifying their data.
    if sum(row["stored_bytes"] for row in record["manifest"]["chunks"]) >= MAX_BUNDLE - ENVELOPE_BYTES:
        raise ValueError("Capsule with metadata exceeds the 8 MiB replica limit")
    for source in replicas.sources(settings, principal, obj, ver, record):
        try:
            return _pack(source, obj, ver, principal, record)
        except (dcf.InvalidData, OSError, KeyError, TypeError, RecursionError):
            continue
    raise dcf.InvalidData("No verified local replica available for upload")


def replicate(settings, principal, obj, ver, *, message_id=None):
    if message_id is not None:
        snowflake(message_id)
    params = _params(settings, principal, obj, ver)
    record = catalog.describe(principal.keyring, obj, ver, dsn=principal.dsn)
    if record is None:
        raise ValueError("Committed version unavailable")
    namespace = record["manifest"]["namespace"]
    if not (principal.allows("read", namespace) and principal.allows("write", namespace)):
        raise PermissionError("Replication requires read and write permission")
    receipt = _receipt(principal, params)
    bundle = None
    if receipt is None:
        if message_id is not None:
            raise ValueError("No pending Discord upload to recover")
        body = _bundle_from_local(settings, principal, obj, ver, record)
        digest = dcf.digest(body).hex()
        reserved = catalog._query("SELECT dse.reserve_discord_replica(%s,%s,%s,%s,%s,%s,%s,%s)",
            (*params, bytes.fromhex(record["manifest_digest"]), bytes.fromhex(digest), len(body)),
            dsn=principal.dsn)
        if reserved:
            bundle = body
        receipt = _receipt(principal, params)
    if receipt is None:
        raise PendingReplica("Discord replica reservation changed. Retry the command.")
    if message_id and receipt["message_id"] not in (None, message_id):
        raise ValueError("Replica already bound to a different Discord message")
    recorded_id = receipt["message_id"] or message_id
    if bundle is None and recorded_id is None:
        raise PendingReplica("An earlier upload has an unknown outcome. Recover it with --message-id.")
    with DiscordTransport(settings.discord) as transport:
        if recorded_id is None:
            try:
                recorded_id = transport.send(bundle)
            except UploadRejected:
                catalog._query("SELECT dse.release_discord_replica(%s,%s,%s,%s,%s,%s)",
                               (*params, bytes.fromhex(receipt["digest"])), dsn=principal.dsn)
                raise
            except DiscordError as exc:
                raise PendingReplica("Discord upload outcome unknown. Check the channel and resume with --message-id.") from exc
            print(f"Discord message ID {recorded_id}", file=sys.stderr, flush=True)
            if not catalog._query("SELECT dse.note_discord_message(%s,%s,%s,%s,%s,%s,%s)",
                                  (*params, bytes.fromhex(receipt["digest"]), recorded_id), dsn=principal.dsn):
                raise catalog.Conflict("Discord replica changed during upload")
        attachment_id, remote = transport.fetch(recorded_id, receipt["digest"], receipt["size"],
                                               receipt["attachment_id"])
    _check_bundle(settings, principal, obj, ver, record, remote)
    if not catalog._query("SELECT dse.confirm_discord_replica(%s,%s,%s,%s,%s,%s,%s,%s)",
                          (*params, bytes.fromhex(receipt["digest"]), recorded_id, attachment_id),
                          dsn=principal.dsn):
        raise catalog.Conflict("Discord replica changed during registration")
    return {"object_id": obj, "version_id": ver, "message_id": recorded_id,
            "attachment_id": attachment_id, "state": "REPLICA_VERIFIED"}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Create an opt-in encrypted Discord replica")
    parser.add_argument("--principal", required=True)
    parser.add_argument("--object", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--message-id", help="recover a pending upload using the original Discord message")
    args = parser.parse_args(argv)
    try:
        settings = Settings.load(os.environ["DSE_API_CONFIG"])
        principal = next(p for p in settings.principals if p.id == args.principal)
        print(json.dumps(replicate(settings, principal, args.object, args.version, message_id=args.message_id)))
        return 0
    except DiscordError as exc:
        print(str(exc), file=sys.stderr)
    except (ValueError, OSError, KeyError, TypeError, StopIteration, ImportError):
        print("Discord replication failed. Check configuration, size, permissions and storage health.",
              file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
