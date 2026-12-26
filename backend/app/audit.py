"""Hash-chained, tamper-evident audit log (per organization) + external anchor file."""
import hashlib
import json
import os

from . import config
from .models import AuditLog, now

GENESIS = "0" * 64


def _canonical(org_id, actor_type, actor_id, action, entity_type, entity_id, details, created_iso):
    return json.dumps({
        "organization_id": org_id, "actor_type": actor_type, "actor_id": actor_id,
        "action": action, "entity_type": entity_type, "entity_id": entity_id,
        "details": details, "created_at": created_iso,
    }, sort_keys=True, separators=(",", ":"))


def entry_hash(prev_hash, org_id, actor_type, actor_id, action, entity_type, entity_id, details, created_iso):
    return hashlib.sha256((prev_hash + _canonical(
        org_id, actor_type, actor_id, action, entity_type, entity_id, details, created_iso)).encode()).hexdigest()


def write_audit(db, org_id, actor_type, actor_id, action, entity_type="", entity_id=None, details=None):
    details = details or {}
    last = (db.query(AuditLog).filter(AuditLog.organization_id == org_id)
            .order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).first())
    prev = last.hash if last else GENESIS
    created = now()
    iso = created.isoformat()
    h = entry_hash(prev, org_id, actor_type, actor_id, action, entity_type, entity_id, details, iso)
    entry = AuditLog(organization_id=org_id, actor_type=actor_type, actor_id=actor_id,
                     action=action, entity_type=entity_type, entity_id=entity_id,
                     details=json.dumps(details, sort_keys=True), prev_hash=prev, hash=h,
                     created_at=created)
    db.add(entry)
    db.flush()
    _write_anchor(org_id, entry)
    return entry


def _write_anchor(org_id, entry):
    path = config.AUDIT_ANCHOR_PATH
    data = {}
    try:
        if os.path.exists(path):
            with open(path) as f:
                data = json.load(f)
    except Exception:
        data = {}
    data[org_id] = {"hash": entry.hash, "audit_id": entry.id, "updated_at": now().isoformat()}
    try:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "w") as f:
            json.dump(data, f, indent=2)
    except Exception:
        pass  # anchor is best-effort; chain verification still works


def verify_chain(db, org_id):
    rows = (db.query(AuditLog).filter(AuditLog.organization_id == org_id)
            .order_by(AuditLog.created_at.asc(), AuditLog.id.asc()).all())
    prev = GENESIS
    for r in rows:
        if r.prev_hash != prev:
            return {"valid": False, "entries": len(rows), "first_bad_id": r.id}
        try:
            details = json.loads(r.details or "{}")
        except Exception:
            return {"valid": False, "entries": len(rows), "first_bad_id": r.id}
        expected = entry_hash(r.prev_hash, r.organization_id, r.actor_type, r.actor_id,
                              r.action, r.entity_type, r.entity_id, details,
                              r.created_at.isoformat())
        if expected != r.hash:
            return {"valid": False, "entries": len(rows), "first_bad_id": r.id}
        prev = r.hash
    # Anchor check: if anchor points at the latest entry, hash must match.
    try:
        if os.path.exists(config.AUDIT_ANCHOR_PATH) and rows:
            with open(config.AUDIT_ANCHOR_PATH) as f:
                anchor = json.load(f).get(org_id)
            if anchor and anchor.get("audit_id") == rows[-1].id and anchor.get("hash") != rows[-1].hash:
                return {"valid": False, "entries": len(rows), "first_bad_id": rows[-1].id}
    except Exception:
        pass
    return {"valid": True, "entries": len(rows), "first_bad_id": None}
