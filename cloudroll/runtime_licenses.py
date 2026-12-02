"""Runtime seats for the commercially licensed database driver.

License pools grant concurrent-instance seats per product, contract region
and legal entity (operator-shared vs customer BYOL).  Every actually running
replica - fixed stage members, stray orphans and rollback targets alike -
must hold a real seat before it starts, and keeps holding it until a runtime
stop proof is presented; a control-plane compensation receipt never frees a
seat by itself, and a stop receipt that timed out leaves the seat occupied.

Every acquisition and return appends to one replayable ledger.  Plan locks
record the ledger high-water mark, stage starts and recovery compensation
write leases into it, and full shutdown settlement references it, so the
vendor audit can rebuild who held which seat at every step.  Retried
commands, late stop proofs and simultaneous dual-region starts cannot let
two instances pass on the same seat: acquisition is check-and-insert inside
the caller's BEGIN IMMEDIATE transaction, and a partial unique index pins
one held lease per (replica, artifact).
"""
import json

from .store import one, rows, tx

DEFAULT_REGION = "default"
DEFAULT_ENTITY = "operator"


def product_of(db, artifact_id):
    binding = one(db, "SELECT product FROM artifact_license WHERE artifact_id=?", (artifact_id,))
    return binding["product"] if binding else None


def artifact_for_digest(db, digest):
    found = one(db, "SELECT a.id AS artifact_id FROM artifact a "
                  "JOIN artifact_license l ON l.artifact_id=a.id WHERE a.digest=? "
                  "ORDER BY a.id LIMIT 1", (digest,))
    return found["artifact_id"] if found else None


def ledger_highwater(db):
    return one(db, "SELECT COALESCE(MAX(seq),0) AS mark FROM license_ledger")["mark"]


def held_lease(db, replica, artifact_id):
    return one(db, "SELECT * FROM seat_lease WHERE replica=? AND artifact_id=? AND status='held'",
               (replica, artifact_id))


def _append_ledger(db, lease_id, action, pool_id, replica, artifact_id, detail):
    db.execute("INSERT INTO license_ledger(lease_id,action,pool_id,replica,artifact_id,detail) "
               "VALUES(?,?,?,?,?,?)", (lease_id, action, pool_id, replica, artifact_id, detail))


def _write_lease(db, lease_id, replica, artifact_id, product, region, entity, pool_id, source):
    db.execute("INSERT INTO seat_lease(id,replica,artifact_id,product,region,entity,pool_id,source,"
               "status,stop_requested,proof) VALUES(?,?,?,?,?,?,?,?,'held',0,NULL)",
               (lease_id, replica, artifact_id, product, region, entity, pool_id, source))
    _append_ledger(db, lease_id, "acquire", pool_id, replica, artifact_id, source)


def _held_counts(db, product):
    return {row["pool_id"]: row["n"] for row in
            rows(db, "SELECT pool_id,COUNT(*) AS n FROM seat_lease WHERE product=? AND status='held' "
                 "GROUP BY pool_id", (product,))}


def _candidate_pools(db, product, region, entity):
    pools = rows(db, "SELECT * FROM license_pool WHERE product=?", (product,))
    usable = [pool for pool in pools
              if (pool["region"] == region or pool["region"] == "*")
              and (pool["kind"] == "shared" or pool["entity"] == entity)]
    # deterministic order: exact contract region first, customer BYOL before
    # operator shared, then pool id
    usable.sort(key=lambda pool: (pool["region"] != region, pool["kind"] != "byol", pool["id"]))
    return usable


def _pick_pool(db, product, region, entity, tentative=None):
    held = _held_counts(db, product)
    for pool in _candidate_pools(db, product, region, entity):
        used = held.get(pool["id"], 0) + (tentative or {}).get(pool["id"], 0)
        if used < pool["seats"]:
            return pool
    return None


def _acquire(db, lease_id, replica, artifact_id, region, entity, source):
    product = product_of(db, artifact_id)
    if not product:
        return "not_licensed_product"
    artifact = one(db, "SELECT * FROM artifact WHERE id=?", (artifact_id,))
    if not artifact:
        return "unknown_artifact"
    existing = one(db, "SELECT * FROM seat_lease WHERE id=?", (lease_id,))
    if existing:
        if existing["replica"] != replica or existing["artifact_id"] != artifact_id:
            return "lease_identity_conflict"
        if existing["status"] == "returned":
            return "lease_already_returned"
        return "acquired:" + existing["pool_id"]
    if held_lease(db, replica, artifact_id):
        return "already_held"
    if artifact["revoked_seq"]:
        return "artifact_revoked"
    pool = _pick_pool(db, product, region, entity)
    if not pool:
        return "no_seat_available"
    _write_lease(db, lease_id, replica, artifact_id, product, region, entity, pool["id"], source)
    return "acquired:" + pool["id"]


def grant(db, pool_id, product, region, entity, kind, seats):
    with tx(db):
        if one(db, "SELECT id FROM license_pool WHERE id=?", (pool_id,)):
            return "pool_identity_conflict"
        if kind not in ("shared", "byol"):
            return "invalid_kind"
        if not product or not region or not entity:
            return "invalid_scope"
        if seats < 1:
            return "invalid_seats"
        db.execute("INSERT INTO license_pool VALUES(?,?,?,?,?,?)",
                   (pool_id, product, region, entity, kind, seats))
        return "accepted"


def bind(db, artifact_id, product):
    with tx(db):
        if not one(db, "SELECT id FROM artifact WHERE id=?", (artifact_id,)):
            return "unknown_artifact"
        existing = one(db, "SELECT product FROM artifact_license WHERE artifact_id=?", (artifact_id,))
        if existing:
            return "accepted" if existing["product"] == product else "binding_conflict"
        db.execute("INSERT INTO artifact_license VALUES(?,?)", (artifact_id, product))
        return "accepted"


def acquire(db, lease_id, replica, artifact_id, region, entity, source="manual"):
    with tx(db):
        return _acquire(db, lease_id, replica, artifact_id, region, entity, source)


def release(db, lease_id, proof=None):
    with tx(db):
        lease = one(db, "SELECT * FROM seat_lease WHERE id=?", (lease_id,))
        if not lease:
            return "unknown_lease"
        if lease["status"] == "returned":
            return "returned" if lease["proof"] == proof else "lease_already_returned"
        if not proof:
            # stop receipt timed out without runtime proof: keep the real
            # occupancy, record the local timeout once
            if not lease["stop_requested"]:
                db.execute("UPDATE seat_lease SET stop_requested=1 WHERE id=?", (lease_id,))
                _append_ledger(db, lease_id, "stop_requested", lease["pool_id"], lease["replica"],
                               lease["artifact_id"], "receipt_timeout")
            return "stop_proof_required"
        db.execute("UPDATE seat_lease SET status='returned',proof=? WHERE id=?", (proof, lease_id))
        _append_ledger(db, lease_id, "returned", lease["pool_id"], lease["replica"],
                       lease["artifact_id"], proof)
        return "returned"


def ensure_seat(db, replica, artifact_id, region, entity, source, lease_id=None):
    """Hook for recovery flows: rollback targets and orphans need a real seat too."""
    if not product_of(db, artifact_id):
        return None
    if held_lease(db, replica, artifact_id):
        return None
    code = _acquire(db, lease_id or source + ":" + replica, replica, artifact_id,
                    region, entity, source)
    return None if code.startswith("acquired:") else code


def ensure_stage_seats(db, plan, stage_id, members):
    """Hook for stage.start: every fixed member must hold a seat before the stage starts.

    Simulates the whole member list first so a stage either starts fully
    licensed or not at all; leases are written inside the caller's
    transaction, so a later failure rolls them back together with the stage.
    """
    product = product_of(db, plan["artifact_id"])
    if not product:
        return None
    artifact = one(db, "SELECT revoked_seq FROM artifact WHERE id=?", (plan["artifact_id"],))
    if artifact["revoked_seq"]:
        return "artifact_revoked"
    tentative = {}
    allocations = []
    for member in members:
        replica = member["replica"]
        if held_lease(db, replica, plan["artifact_id"]):
            continue
        region = member.get("region", DEFAULT_REGION)
        entity = member.get("entity", DEFAULT_ENTITY)
        pool = _pick_pool(db, product, region, entity, tentative)
        if not pool:
            return "no_seat_available:" + replica
        tentative[pool["id"]] = tentative.get(pool["id"], 0) + 1
        allocations.append((replica, region, entity, pool["id"]))
    for replica, region, entity, pool_id in allocations:
        _write_lease(db, "stage:" + stage_id + ":" + replica, replica, plan["artifact_id"],
                     product, region, entity, pool_id, "stage:" + stage_id)
    return None


def arrange(db, arrange_id, plan_id, members):
    """Remaining feasible stage arrangement under current real occupancy.

    Does not move seats; records a deferred-effective stage plan for the
    replicas that cannot be seated right now, so they can be activated once
    a runtime stop proof frees a seat.
    """
    with tx(db):
        payload = json.dumps({"plan_id": plan_id, "members": members}, sort_keys=True)
        previous = one(db, "SELECT * FROM arrangement WHERE id=?", (arrange_id,))
        if previous:
            if previous["payload"] != payload:
                return "arrange_identity_conflict"
            return json.loads(previous["result"])
        plan = one(db, "SELECT * FROM plan WHERE id=?", (plan_id,))
        if not plan:
            return "unknown_plan"
        product = product_of(db, plan["artifact_id"])
        artifact = one(db, "SELECT revoked_seq FROM artifact WHERE id=?", (plan["artifact_id"],))
        started = []
        deferred = []
        tentative = {}
        for member in members:
            replica = member["replica"]
            region = member.get("region", DEFAULT_REGION)
            entity = member.get("entity", DEFAULT_ENTITY)
            reason = None
            if product:
                if artifact["revoked_seq"]:
                    reason = "artifact_revoked"
                elif not held_lease(db, replica, plan["artifact_id"]):
                    pool = _pick_pool(db, product, region, entity, tentative)
                    if pool:
                        tentative[pool["id"]] = tentative.get(pool["id"], 0) + 1
                    else:
                        reason = "no_seat_available"
            if reason:
                deferred.append(replica)
                db.execute("INSERT INTO deferred_stage VALUES(?,?,?,?,?,?,?,?)",
                           (arrange_id + ":" + replica, plan_id, replica, region, entity,
                            plan["artifact_id"], reason, "deferred"))
            else:
                started.append(replica)
        result = {"started": started, "deferred": deferred}
        db.execute("INSERT INTO arrangement VALUES(?,?,?,?)",
                   (arrange_id, plan_id, payload, json.dumps(result, sort_keys=True)))
        return result


def activate_deferred(db, defer_id):
    with tx(db):
        entry = one(db, "SELECT * FROM deferred_stage WHERE id=?", (defer_id,))
        if not entry:
            return "unknown_deferral"
        if entry["status"] == "activated":
            return "already_activated"
        if entry["status"] != "deferred":
            return "deferral_not_active"
        held = held_lease(db, entry["replica"], entry["artifact_id"])
        if held:
            db.execute("UPDATE deferred_stage SET status='activated' WHERE id=?", (defer_id,))
            return "activated:" + held["pool_id"]
        code = _acquire(db, "deferred:" + defer_id, entry["replica"], entry["artifact_id"],
                        entry["region"], entry["entity"], "deferred:" + defer_id)
        if not code.startswith("acquired:"):
            return code
        db.execute("UPDATE deferred_stage SET status='activated' WHERE id=?", (defer_id,))
        return "activated:" + code.split(":", 1)[1]


def settle(db, settlement_id, product):
    with tx(db):
        if one(db, "SELECT id FROM license_settlement WHERE id=?", (settlement_id,)):
            return "duplicate_settlement"
        outstanding = [lease["id"] for lease in
                       rows(db, "SELECT id FROM seat_lease WHERE product=? AND status='held' "
                            "ORDER BY id", (product,))]
        if outstanding:
            return "leases_outstanding:" + ",".join(outstanding)
        mark = ledger_highwater(db)
        db.execute("INSERT INTO license_settlement VALUES(?,?,?)", (settlement_id, product, mark))
        return "settled:" + str(mark)


def usage(db, product=None):
    with tx(db):
        pools = (rows(db, "SELECT * FROM license_pool ORDER BY id") if product is None
                 else rows(db, "SELECT * FROM license_pool WHERE product=? ORDER BY id", (product,)))
        report = {}
        for pool in pools:
            holders = [lease["replica"] for lease in
                       rows(db, "SELECT replica FROM seat_lease WHERE pool_id=? AND status='held' "
                            "ORDER BY replica", (pool["id"],))]
            report[pool["id"]] = {"product": pool["product"], "region": pool["region"],
                                  "entity": pool["entity"], "kind": pool["kind"],
                                  "seats": pool["seats"], "held": len(holders),
                                  "free": pool["seats"] - len(holders), "holders": holders}
        return {"pools": report, "ledger_seq": ledger_highwater(db)}
