"""Repair primary capsule files from a verified replica, retaining damaged originals."""
import argparse
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

from . import catalog, dcf, replicas
from .access import Settings
from .local import exclusive_lock, sync_directory


def replace_bytes(path, body):
    """Flush a same-directory temporary file before atomic replacement."""
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".repair-tmp-", delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        sync_directory(path.parent)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def preserve_file(source, destination):
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=destination.parent, prefix=".evidence-", delete=False) as stream:
            temporary = Path(stream.name)
            with source.open("rb") as original:
                shutil.copyfileobj(original, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
        sync_directory(destination.parent)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def repair(settings, principal, obj, ver, repair_id=None):
    obj, ver = dcf.identifier(obj, 7), dcf.identifier(ver, 7)
    repair_id = dcf.identifier(repair_id, 7) if repair_id else dcf.uuid7()
    record = catalog.describe(principal.keyring, obj, ver, dsn=principal.dsn)
    if record is None:
        raise ValueError("Committed version unavailable")
    namespace = record["manifest"]["namespace"]
    if not (principal.allows("read", namespace) and principal.allows("write", namespace)):
        raise PermissionError("Repair requires read and write permission")
    primary = settings.store / principal.keyring.tenant
    if primary.resolve() != Path(record["store_root"]).resolve():
        raise ValueError("Primary belongs to another storage root")
    target = primary / ver
    if any(p.is_symlink() for p in (primary, target, target / "chunks")):
        raise PermissionError("Repair cannot follow symbolic-link directories")
    primary.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = primary / (".repair-lock-" + ver)
    id_lock = primary / (".repair-id-lock-" + repair_id)
    if lock.is_symlink() or id_lock.is_symlink():
        raise PermissionError("Invalid repair lock")
    with exclusive_lock(lock), exclusive_lock(id_lock):
        journal = primary / (".repair-" + repair_id)
        if journal.is_symlink():
            raise PermissionError("Invalid repair journal")
        journal.mkdir(mode=0o700, exist_ok=True)
        metadata = {"object_id": obj, "version_id": ver, "principal_id": principal.id,
                    "manifest_digest": record["manifest_digest"]}
        identity = journal / "identity.json"
        if identity.exists():
            if dcf.read_json(identity, 4096) != metadata:
                raise ValueError("Repair ID reused with different inputs")
        else:
            replace_bytes(identity, dcf.canonical(metadata))
            sync_directory(journal)
            sync_directory(primary)
        completed = journal / "completed.json"
        if completed.exists():
            replicas.verify_source(primary, principal, obj, ver, record["manifest_digest"])
            receipt = dcf.read_json(completed, 4096)
        else:
            source = None
            for root in replicas.sources(settings, principal, obj, ver, record):
                if root.resolve() == primary.resolve():
                    continue
                try:
                    manifest = replicas.verify_source(root, principal, obj, ver, record["manifest_digest"])
                    source = root / ver
                    break
                except (ValueError, OSError, KeyError, TypeError, RecursionError):
                    continue
            if source is None:
                raise dcf.InvalidData("No approved healthy replica available")
            with tempfile.TemporaryDirectory(dir=journal, prefix=".repair-stage-") as staging:
                staged_version = Path(staging) / ver
                staged_version.mkdir()
                replicas.copy_capsule(source, staged_version, manifest)
                replicas.verify_source(Path(staging), principal, obj, ver, record["manifest_digest"])
                source = staged_version
                target.mkdir(mode=0o700, exist_ok=True)
                (target / "chunks").mkdir(exist_ok=True)
                changes = journal / "changes"
                changes.mkdir(exist_ok=True)
                originals = journal / "originals"
                originals.mkdir(exist_ok=True)
                files = [("manifest.json", dcf.MAX_MANIFEST), ("envelope.json", 1024)]
                files.extend((f"chunks/{row['index']:08x}.bin", row["stored_bytes"]) for row in manifest["chunks"])
                for index, (name, limit) in enumerate(files):
                    destination = target / name
                    if destination.is_symlink() or (destination.exists() and not destination.is_file()):
                        raise PermissionError("Repair requires regular capsule files")
                    with (source / name).open("rb") as stream:
                        body = stream.read(limit + 1)
                    if len(body) > limit:
                        raise dcf.InvalidData("Replica changed during repair")
                    if destination.exists():
                        with destination.open("rb") as stream:
                            if stream.read(limit + 1) == body:
                                continue
                    marker = changes / f"{index:08x}.json"
                    if not marker.exists():
                        replace_bytes(marker, dcf.canonical({"file": name}))
                        sync_directory(changes)
                    saved = originals / name
                    if destination.exists() and not saved.exists():
                        saved.parent.mkdir(parents=True, exist_ok=True)
                        preserve_file(destination, saved)
                        sync_directory(originals)
                        sync_directory(journal)
                    replace_bytes(destination, body)
                replicas.verify_source(primary, principal, obj, ver, record["manifest_digest"])
                sync_directory(target / "chunks")
                sync_directory(target)
                sync_directory(primary)
                receipt = {"object_id": obj, "version_id": ver, "repair_id": repair_id,
                           "state": "PRIMARY_VERIFIED", "repaired_files": len(list(changes.glob("*.json")))}
                replace_bytes(completed, dcf.canonical(receipt))
                sync_directory(journal)
        catalog._query("SELECT dse.record_repair(%s,%s,%s,%s,%s,%s,%s,%s)",
            (principal.keyring.tenant, principal.keyring.signer_id, principal.id, repair_id, obj, ver,
             receipt["repaired_files"], bytes.fromhex(record["manifest_digest"])), dsn=principal.dsn)
        return receipt


def main(argv=None):
    parser = argparse.ArgumentParser(description="Repair a primary capsule from a verified replica")
    parser.add_argument("--principal", required=True)
    parser.add_argument("--object", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--repair-id", help="reuse this UUIDv7 to resume a previous repair")
    args = parser.parse_args(argv)
    try:
        settings = Settings.load(os.environ["DSE_API_CONFIG"])
        principal = next(p for p in settings.principals if p.id == args.principal)
        print(json.dumps(repair(settings, principal, args.object, args.version, args.repair_id)))
        return 0
    except (ValueError, OSError, KeyError, StopIteration, TypeError):
        print("Repair failed. Retained journals identify attempts that can be resumed.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
