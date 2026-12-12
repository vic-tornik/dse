"""Verify catalog placements and inspect local candidates without deleting payloads."""
import argparse
import json
import os
from pathlib import Path
import sys

from . import capsule, catalog, dcf
from .access import Settings


def verify(settings, principal, record):
    obj, ver = record["object_id"], record["version_id"]
    if not principal.allows("read", record["namespace"]):
        raise PermissionError("Verification denied")
    store = settings.store / principal.keyring.tenant
    state = "VERIFIED"
    try:
        if Path(record["store_root"]).resolve() != store.resolve():
            state = "UNAVAILABLE"
        else:
            manifest, _ = capsule.catalog_material(store, principal.keyring, obj, ver)
            if dcf.digest(dcf.canonical(manifest)).hex() != record["manifest_digest"]:
                state = "CORRUPT"
    except FileNotFoundError:
        state = "MISSING"
    except (ValueError, KeyError, TypeError, RecursionError):
        state = "CORRUPT"
    except OSError:
        state = "UNAVAILABLE"
    event = catalog._query("SELECT dse.record_verification(%s,%s,%s,%s,%s,%s,%s)",
        (principal.keyring.tenant, principal.keyring.signer_id, principal.id, obj, ver,
         bytes.fromhex(record["manifest_digest"]), state), dsn=principal.dsn)
    return {"kind": "verification", "object_id": obj, "version_id": ver, "state": state, "event_id": str(event)}


def scan(settings, principal, max_versions=1000, after_object=None, after_version=None):
    if "read" not in principal.actions:
        raise PermissionError("Reconciliation requires read permission")
    if max_versions < 1 or (after_object is None) != (after_version is None):
        raise ValueError("Use a positive limit and a complete cursor")
    if after_object is not None:
        dcf.identifier(after_object, 7)
        dcf.identifier(after_version, 7)
    checked = 0
    while True:
        page = catalog._query("SELECT dse.version_page(%s,%s,%s,%s,%s,%s)",
            (principal.keyring.tenant, principal.keyring.signer_id, sorted(principal.namespaces),
             after_object, after_version, 100), dsn=principal.dsn)
        for record in page:
            if checked == max_versions:
                yield {"kind": "summary", "checked": checked, "truncated": True,
                       "after_object": after_object, "after_version": after_version}
                return
            yield verify(settings, principal, record)
            checked += 1
            after_object, after_version = record["object_id"], record["version_id"]
        if len(page) < 100:
            yield {"kind": "summary", "checked": checked, "truncated": False,
                   "after_object": after_object, "after_version": after_version}
            return


def inventory(settings, principal, limit=1000):
    if "read" not in principal.actions:
        raise PermissionError("Inventory requires read permission")
    store = settings.store / principal.keyring.tenant
    if not store.exists():
        return
    inspected = 0
    with os.scandir(store) as entries:
        for entry in entries:
            if inspected >= limit:
                yield {"kind": "inventory_summary", "inspected": inspected, "truncated": True}
                return
            inspected += 1
            if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                continue
            if entry.name.startswith((".stage-", ".replica-stage-")):
                yield {"kind": "inventory", "entry": entry.name, "state": "STAGING_DIRECTORY"}
                continue
            if entry.name.startswith(".repair-"):
                yield {"kind": "inventory", "entry": entry.name, "state": "REPAIR_EVIDENCE"}
                continue
            try:
                ver = dcf.identifier(entry.name, 7)
                data = dcf.read_json(Path(entry.path) / "manifest.json", dcf.MAX_MANIFEST)
                obj = dcf.identifier(data["object_id"], 7)
                manifest = capsule.verified_manifest(Path(entry.path), ver, principal.keyring, obj)
            except (ValueError, OSError, KeyError, TypeError, RecursionError):
                yield {"kind": "inventory", "entry": entry.name, "state": "UNRECOGNIZED_DIRECTORY"}
                continue
            if not principal.allows("read", manifest["namespace"]):
                continue
            if catalog.describe(principal.keyring, obj, ver, dsn=principal.dsn) is None:
                yield {"kind": "inventory", "object_id": obj, "version_id": ver, "state": "UNCOMMITTED_AT_CHECK"}
    yield {"kind": "inventory_summary", "inspected": inspected, "truncated": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description="DSE local reconciliation")
    parser.add_argument("--principal", required=True, help="configured application identity")
    parser.add_argument("--max-versions", type=int, default=1000)
    parser.add_argument("--after-object")
    parser.add_argument("--after-version")
    parser.add_argument("--inventory", action="store_true", help="also inspect up to 1000 local entries")
    args = parser.parse_args(argv)
    try:
        settings = Settings.load(os.environ["DSE_API_CONFIG"])
        principal = next((p for p in settings.principals if p.id == args.principal), None)
        if principal is None:
            raise ValueError("Unknown configured principal")
        unhealthy = False
        for row in scan(settings, principal, args.max_versions, args.after_object, args.after_version):
            print(json.dumps(row))
            unhealthy |= row.get("state", "VERIFIED") != "VERIFIED"
        if args.inventory:
            for row in inventory(settings, principal):
                print(json.dumps(row))
        return 2 if unhealthy else 0
    except (ValueError, OSError, KeyError):
        print("Reconciliation failed. Check configuration, permissions and database availability.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
