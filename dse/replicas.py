"""Verified local ciphertext replicas and approved-source fallback."""
import argparse
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

from . import capsule, catalog, dcf
from .access import Settings
from .local import LocalChunks, sync_directory, write_file


def sources(settings, principal, obj, ver, record):
    primary = (settings.store / principal.keyring.tenant).resolve()
    result = [primary] if Path(record["store_root"]).resolve() == primary else []
    if settings.replica_roots:
        registered = catalog._query("SELECT dse.replica_roots(%s,%s,%s,%s)",
            (principal.keyring.tenant, principal.keyring.signer_id, obj, ver), dsn=principal.dsn)
        approved = {(r / principal.keyring.tenant).resolve() for r in settings.replica_roots}
        result.extend(Path(r) for r in registered if Path(r).resolve() in approved and Path(r) not in result)
    return result


def verify_source(root, principal, obj, ver, expected_digest):
    manifest, _ = capsule.catalog_material(root, principal.keyring, obj, ver)
    if dcf.digest(dcf.canonical(manifest)).hex() != expected_digest:
        raise dcf.InvalidData("Replica differs from catalog manifest")
    return manifest


def restore(settings, principal, obj, ver, record, destination):
    if not principal.allows("read", record["manifest"]["namespace"]):
        raise PermissionError("Restore denied")
    for root in sources(settings, principal, obj, ver, record):
        try:
            verify_source(root, principal, obj, ver, record["manifest_digest"])
            return capsule.recover(root, principal.keyring, obj, ver, destination)
        except (ValueError, OSError, KeyError, TypeError, RecursionError):
            if destination.exists():
                # A destination created by a successful restore is never replaced.
                raise
    if settings.discord is not None:
        from . import discord_replica
        return discord_replica.restore(settings, principal, obj, ver, record, destination)
    raise dcf.InvalidData("No approved verified copy available")


def copy_capsule(source, version_dir, manifest):
    (version_dir / "chunks").mkdir()
    for name, limit in (("manifest.json", dcf.MAX_MANIFEST), ("envelope.json", 1024)):
        with (source / name).open("rb") as stream:
            body = stream.read(limit + 1)
        if len(body) > limit:
            raise dcf.InvalidData("Capsule metadata exceeds size limit")
        write_file(version_dir / name, body)
    original = LocalChunks(source / "chunks")
    copied = LocalChunks(version_dir / "chunks")
    for row in manifest["chunks"]:
        copied.put(row["index"], original.get(row["index"], row["stored_bytes"],
                                             dcf.dec(row["ciphertext_sha256"], 32)))


def replicate(settings, principal, obj, ver, destination_root):
    dcf.identifier(obj, 7)
    dcf.identifier(ver, 7)
    destination_root = Path(destination_root).resolve()
    if destination_root not in {p.resolve() for p in settings.replica_roots}:
        raise PermissionError("Replica destination is not approved")
    record = catalog.describe(principal.keyring, obj, ver, dsn=principal.dsn)
    if record is None:
        raise ValueError("Committed version unavailable")
    namespace = record["manifest"]["namespace"]
    if not (principal.allows("read", namespace) and principal.allows("write", namespace)):
        raise PermissionError("Replication requires read and write permission")
    target_store = destination_root / principal.keyring.tenant
    target = target_store / ver
    if target_store.is_symlink() or target.is_symlink():
        raise PermissionError("Replica directories cannot be symbolic links")
    if not target.exists():
        source, manifest = None, None
        for root in sources(settings, principal, obj, ver, record):
            try:
                manifest = verify_source(root, principal, obj, ver, record["manifest_digest"])
                source = root / ver
                break
            except (ValueError, OSError, KeyError, TypeError, RecursionError):
                continue
        if source is None:
            raise dcf.InvalidData("No verified source available")
        target_store.mkdir(mode=0o700, parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix=".replica-stage-", dir=target_store))
        try:
            version_dir = staging / ver
            version_dir.mkdir()
            copy_capsule(source, version_dir, manifest)
            verify_source(staging, principal, obj, ver, record["manifest_digest"])
            sync_directory(version_dir / "chunks")
            sync_directory(version_dir)
            try:
                version_dir.rename(target)
            except OSError:
                if not target.exists():
                    raise
                verify_source(target_store, principal, obj, ver, record["manifest_digest"])
            sync_directory(target_store)
        finally:
            shutil.rmtree(staging)
    verify_source(target_store, principal, obj, ver, record["manifest_digest"])
    catalog._query("SELECT dse.register_replica(%s,%s,%s,%s,%s,%s)",
        (principal.keyring.tenant, principal.keyring.signer_id, obj, ver,
         bytes.fromhex(record["manifest_digest"]), str(target_store.resolve())), dsn=principal.dsn)
    return {"object_id": obj, "version_id": ver, "state": "REPLICA_VERIFIED"}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Create a verified local ciphertext replica")
    parser.add_argument("--principal", required=True)
    parser.add_argument("--object", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--destination", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        settings = Settings.load(os.environ["DSE_API_CONFIG"])
        principal = next(p for p in settings.principals if p.id == args.principal)
        print(json.dumps(replicate(settings, principal, args.object, args.version, args.destination)))
        return 0
    except (ValueError, OSError, KeyError, StopIteration, TypeError):
        print("Replication failed. Check permissions, configuration and storage health.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
