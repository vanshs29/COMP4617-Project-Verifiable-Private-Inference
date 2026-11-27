"""Data Holder: owns the Titanic passenger records, maintains the public
append-only registry log (Merkle tree + Signed Tree Heads), and serves raw
features to the Model Owner only over an internal-key-gated endpoint. Per
SYSTEM-DESIGN.md §4.1, the registry entry is the only thing anyone else
(Model Owner, Querier) is meant to see publicly -- raw features cross a
wire exactly once, to the Model Owner, per request.
"""
import json
import os
import random
import sys
import time

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common import config, crypto
from common.commitment import compute_commitment
from common.live_log import LiveLog
from common.registry_log import RegistryLog

app = FastAPI(title="Data Holder")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

log = LiveLog()
os.makedirs(config.DH_SCRATCH, exist_ok=True)

with open(config.PASSENGERS_PATH) as f:
    _export = json.load(f)
FEATURE_ORDER = _export["feature_order"]
PASSENGERS = _export["passengers"]

with open(config.SETTINGS_PATH) as f:
    _settings = json.load(f)
INPUT_SCALE = _settings["run_args"]["input_scale"]

SK, PK = crypto.generate_keypair()
REGISTRY = RegistryLog(SK)

# Per-id live state: current salt/epoch/logged-ness.
_state: dict[str, dict] = {}

# Attack toggle: "serve wrong index" (ATTACKS.md core G5 witness-swap attack).
# One-shot -- arming it changes only the NEXT /internal/records request, for
# any requested id, then disarms itself. Never announced as a lie anywhere;
# the Querier has to notice the resulting commitment mismatch on its own.
_wrong_index: dict = {"enabled": False, "target_pid": None}

# Attack toggle: "stale replay" (ATTACKS.md A3, freshness). Arming it (a)
# snapshots the target id's current state, (b) immediately bumps that id to
# a genuinely new, logged epoch, then (c) the next /internal/records request
# specifically for that id gets served the OLD snapshot instead of the new
# current one -- one-shot, then disarms. Unlike wrong_index, the stale
# snapshot is a real, previously-valid, previously-logged version of this
# same id, not another id's data.
_stale_replay: dict = {"enabled": False, "target_pid": None, "stale_state": None}

# Attack toggle: "equivocation / split view" (ATTACKS.md A1 residual --
# without blockchain anchoring, which this prototype deliberately omits per
# PROTOTYPE-DESIGN.md Decision 3). Arming it forks the log at the current
# point: two named Querier sessions each get pinned to their own branch
# (same signing key, same apparent DH identity) that diverge by exactly one
# entry for the target passenger. Each branch is independently
# self-consistent -- a single session watching only its own branch never
# sees anything wrong on its own. The fork is only observable by a third
# party (the Querier's auditor-comparison endpoint) that fetches both
# sessions' views side by side. Persists until disarmed -- unlike the
# one-shot toggles above, the point here is to be queried repeatedly from
# both sessions.
_fork: dict = {"enabled": False, "diverge_pid": None, "verifier_a": None, "verifier_b": None, "branch_b": None}

_rng = random.Random(42)


def _branch_for(viewer_session: str | None) -> RegistryLog:
    """Which log a read endpoint should answer from. `viewer_session` is
    whatever the caller sends -- normally a Querier process's stable
    VERIFIER_ID, not a browser session id (see common/config.py). Branch
    A is just the main REGISTRY (also what the Data Holder's own GUI
    shows); branch B only exists while the fork toggle is armed, and only
    for the one verifier pinned to it -- everyone else, including
    unrecognized callers, sees branch A."""
    if _fork["enabled"] and viewer_session is not None and viewer_session == _fork["verifier_b"]:
        return _fork["branch_b"]
    return REGISTRY


def _register(pid: str, log_it: bool = True):
    record = PASSENGERS[pid]
    # Integer-valued, not a general float: ezkl's witness-generation pipeline
    # appears to round scaled inputs through f32 internally, while the
    # standalone float_to_felt helper (used by common/commitment.py to
    # compute this same hash outside the circuit) stays in f64 -- for
    # large-magnitude arbitrary fractions the two can round to different
    # integers and the commitments silently diverge. Integers are exact in
    # f32 up to 2^24, well above this range, so this sidesteps it rather
    # than papering over it. See PROTOTYPE-DESIGN.md build log.
    salt = float(_rng.randint(1, 2_000_000))
    epoch = _state.get(pid, {}).get("epoch", 0) + 1
    commitment = compute_commitment(record["features"], int(pid), salt, INPUT_SCALE)
    entry = None
    if log_it:
        entry = REGISTRY.append(int(pid), commitment, epoch)
    _state[pid] = {
        "features": record["features"],
        "salt": salt,
        "epoch": epoch,
        "commitment": commitment,
        "logged": log_it,
        "log_index": entry["index"] if entry else None,
    }
    return _state[pid]


log.emit(
    "Started up and created a secure signing key.",
    f"Starting up. Signing keypair generated: pubkey {crypto.pubkey_hex(PK)[:16]}...",
)
_t0 = time.monotonic()
for _pid in PASSENGERS:
    _register(_pid)
log.emit(
    f"Loaded and registered all {len(PASSENGERS)} passenger records into the public log.",
    f"Registered and logged {len(PASSENGERS)} passenger records "
    f"({(time.monotonic() - _t0) * 1000:.0f} ms). Log size = {REGISTRY.size()}.",
    level="ok",
)


def _passenger_or_404(pid: str) -> dict:
    if pid not in PASSENGERS:
        raise HTTPException(status_code=404, detail=f"Unknown passenger id: {pid}")
    return PASSENGERS[pid]


@app.get("/health")
def health():
    return {"status": "ok", "role": "data_holder", "num_passengers": len(PASSENGERS), "log_size": REGISTRY.size()}


@app.get("/passengers")
def list_passengers():
    return {"ids": sorted(int(pid) for pid in PASSENGERS)}


@app.get("/passenger/{pid}/public")
def passenger_public(pid: str):
    """Demo-only introspection (would not exist in a real deployment): lets
    the GUI show the private record side by side with what actually crosses
    a wire, to make the privacy guarantee visible rather than just asserted."""
    _passenger_or_404(pid)
    return {"id": int(pid), "raw_fields": PASSENGERS[pid]["raw_fields"], "label_survived": PASSENGERS[pid]["label"]}


@app.get("/private/features")
def private_features(offset: int = 0, limit: int = 200):
    """Demo-only introspection (would not exist in a real deployment): the
    actual private dataset DH holds, shown so the GUI can make the privacy
    guarantee visible by contrast with the "Public record" tab (which shows
    only commitments) -- this table never crosses a wire to anyone but the
    Model Owner, and then only one row at a time, on request."""
    ids = sorted(int(pid) for pid in PASSENGERS)
    page_ids = ids[offset: offset + limit]
    rows = []
    for pid in page_ids:
        spid = str(pid)
        record = PASSENGERS[spid]
        state = _state[spid]
        rows.append({
            "id": pid,
            "raw_fields": record["raw_fields"],
            "label_survived": record["label"],
            "current_epoch": state["epoch"],
            "logged": state["logged"],
        })
    return {"total": len(ids), "offset": offset, "limit": limit, "rows": rows}


@app.get("/toggle/wrong_index")
def get_wrong_index_toggle():
    return dict(_wrong_index)


@app.post("/toggle/wrong_index")
def set_wrong_index_toggle(enabled: bool, target_pid: int | None = None):
    if enabled:
        if target_pid is None or str(target_pid) not in PASSENGERS:
            raise HTTPException(status_code=400, detail="target_pid must be a valid passenger id to arm this toggle")
        _wrong_index["enabled"] = True
        _wrong_index["target_pid"] = target_pid
        log.emit(
            f"(Attack toggle armed) The next request for any passenger's data will actually be served "
            f"passenger {target_pid}'s data instead.",
            f"[toggle] wrong_index ARMED: next /internal/records request will substitute target_pid={target_pid}.",
            level="attack",
        )
    else:
        _wrong_index["enabled"] = False
        _wrong_index["target_pid"] = None
        log.emit(
            "(Attack toggle disarmed.)",
            "[toggle] wrong_index disarmed.",
            level="attack",
        )
    return dict(_wrong_index)


@app.get("/toggle/stale_replay")
def get_stale_replay_toggle():
    s = _stale_replay
    return {
        "enabled": s["enabled"],
        "target_pid": s["target_pid"],
        "stale_epoch": s["stale_state"]["epoch"] if s["stale_state"] else None,
    }


@app.post("/toggle/stale_replay")
def set_stale_replay_toggle(enabled: bool, target_pid: int | None = None):
    if enabled:
        pid = str(target_pid) if target_pid is not None else None
        if pid is None or pid not in PASSENGERS:
            raise HTTPException(status_code=400, detail="target_pid must be a valid passenger id to arm this toggle")
        stale_snapshot = dict(_state[pid])
        new_state = _register(pid, log_it=True)
        _stale_replay["enabled"] = True
        _stale_replay["target_pid"] = target_pid
        _stale_replay["stale_state"] = stale_snapshot
        log.emit(
            f"(Attack toggle armed) Passenger {target_pid}'s record was just genuinely updated to version "
            f"{new_state['epoch']} in the public log, but the next request specifically for passenger "
            f"{target_pid} will actually be served the superseded version {stale_snapshot['epoch']} instead.",
            f"[toggle] stale_replay ARMED: id={target_pid} bumped to epoch={new_state['epoch']} and logged; "
            f"next matching /internal/records request will serve the superseded epoch={stale_snapshot['epoch']} "
            "snapshot.",
            level="attack",
        )
    else:
        _stale_replay["enabled"] = False
        _stale_replay["target_pid"] = None
        _stale_replay["stale_state"] = None
        log.emit("(Attack toggle disarmed.)", "[toggle] stale_replay disarmed.", level="attack")
    return get_stale_replay_toggle()


@app.get("/toggle/fork_log")
def get_fork_toggle():
    return {
        "enabled": _fork["enabled"],
        "diverge_pid": _fork["diverge_pid"],
        "verifier_a": _fork["verifier_a"],
        "verifier_b": _fork["verifier_b"],
    }


@app.post("/toggle/fork_log")
def set_fork_toggle(
    enabled: bool,
    diverge_pid: int | None = None,
    verifier_a: str | None = None,
    verifier_b: str | None = None,
):
    """`verifier_a`/`verifier_b` are each a Querier's stable VERIFIER_ID
    (e.g. 'querier-8103', 'querier-8104') -- normally two independent
    Querier processes (see manage.py launch-querier), not two browser
    sessions against one process. Any caller not recognized as
    `verifier_b` (including `verifier_a` itself) sees branch A."""
    if enabled:
        pid = str(diverge_pid) if diverge_pid is not None else None
        if pid is None or pid not in PASSENGERS:
            raise HTTPException(status_code=400, detail="diverge_pid must be a valid passenger id")
        if not verifier_a or not verifier_b or verifier_a == verifier_b:
            raise HTTPException(status_code=400, detail="verifier_a and verifier_b must be two distinct, non-empty verifier ids")

        branch_b = RegistryLog(SK)
        branch_b.entries = list(REGISTRY.entries)
        branch_b._leaves = list(REGISTRY._leaves)

        record = PASSENGERS[pid]
        new_epoch = _state[pid]["epoch"] + 1
        salt_a = float(_rng.randint(1, 2_000_000))
        commit_a = compute_commitment(record["features"], int(pid), salt_a, INPUT_SCALE)
        REGISTRY.append(int(pid), commit_a, new_epoch)

        salt_b = float(_rng.randint(1, 2_000_000))
        commit_b = compute_commitment(record["features"], int(pid), salt_b, INPUT_SCALE)
        branch_b.append(int(pid), commit_b, new_epoch)

        _fork.update({
            "enabled": True, "diverge_pid": diverge_pid,
            "verifier_a": verifier_a, "verifier_b": verifier_b, "branch_b": branch_b,
        })
        log.emit(
            f"(Attack toggle armed) The public log just split into two branches that each look completely "
            f"honest on their own. Verifier '{verifier_a}' (and anyone else) will keep seeing the original "
            f"branch; verifier '{verifier_b}' will be shown a different branch where passenger {diverge_pid} "
            "was updated differently. Both branches are signed with the same key and grow normally from "
            "here -- this will persist until disarmed.",
            f"[toggle] fork_log ARMED: log forked at diverge_pid={diverge_pid}, new_epoch={new_epoch}. "
            f"Branch A (default, size {REGISTRY.size()}) served to viewer_session={verifier_a!r} and any "
            f"unrecognized caller; branch B (size {branch_b.size()}) served only to "
            f"viewer_session={verifier_b!r}. Same signing key on both branches -- not a bug, the point: "
            "equivocation is cryptographically indistinguishable from honesty to any single verifier.",
            level="attack",
        )
    else:
        _fork.update({"enabled": False, "diverge_pid": None, "verifier_a": None, "verifier_b": None, "branch_b": None})
        log.emit(
            "(Attack toggle disarmed -- back to a single public log for everyone.)",
            "[toggle] fork_log disarmed.",
            level="attack",
        )
    return get_fork_toggle()


@app.post("/internal/records/{pid}")
def get_record(pid: str, x_internal_key: str = Header(default=None)):
    if x_internal_key != config.INTERNAL_KEY:
        raise HTTPException(status_code=401, detail="missing or invalid internal key")
    _passenger_or_404(pid)

    serve_state = _state[pid]
    attack_note = None  # (simple, technical) description if this response substitutes real data; else None

    if _wrong_index["enabled"]:
        target = str(_wrong_index["target_pid"])
        _wrong_index["enabled"] = False
        _wrong_index["target_pid"] = None
        if target in PASSENGERS and target != pid:
            serve_state = _state[target]
            attack_note = (
                f"Received a request for passenger {pid}'s data, but actually served passenger {target}'s "
                "data instead.",
                f"[ATTACK] Requested id={pid}; served id={target}'s features/salt/epoch instead "
                "(wrong_index toggle, one-shot, now disarmed).",
            )
    elif _stale_replay["enabled"] and pid == str(_stale_replay["target_pid"]):
        stale = _stale_replay["stale_state"]
        current_epoch = _state[pid]["epoch"]
        _stale_replay["enabled"] = False
        _stale_replay["target_pid"] = None
        _stale_replay["stale_state"] = None
        serve_state = stale
        attack_note = (
            f"Received a request for passenger {pid}'s data, but served the superseded version "
            f"{stale['epoch']} instead of the current version {current_epoch}.",
            f"[ATTACK] Requested id={pid} (current logged epoch={current_epoch}); served stale "
            f"epoch={stale['epoch']} snapshot instead (stale_replay toggle, one-shot, now disarmed).",
        )

    if attack_note:
        log.emit(attack_note[0], attack_note[1], level="attack")
    else:
        log.emit(
            f"Sent passenger {pid}'s data to the Model Owner so it can make a prediction.",
            f"Served features for id={pid} to Model Owner (epoch {serve_state['epoch']}).",
        )
    return {
        "id": int(pid),
        "feature_order": FEATURE_ORDER,
        "features": serve_state["features"],
        "salt": serve_state["salt"],
        "epoch": serve_state["epoch"],
    }


@app.get("/log/pubkey")
def log_pubkey():
    return {"pubkey": crypto.pubkey_hex(PK)}


@app.get("/sth")
def get_sth(viewer_session: str | None = None):
    """The Signed Tree Head: a signed snapshot of the current public log
    (size + root hash). Served at a top-level path on the Data Holder's
    own socket -- there is exactly one log, so it doesn't need to live
    under /log/. `viewer_session` only matters while the fork_log toggle
    is armed; otherwise there is only ever one log to answer from."""
    reg = _branch_for(viewer_session)
    sth = reg.sth()
    log.emit(
        "Gave out the current snapshot of the public log.",
        f"Issued STH: size={sth['size']}, root={sth['root'][:16]}...",
    )
    return sth


@app.get("/log/entry/{index}")
def log_entry(index: int):
    try:
        return REGISTRY.entry(index)
    except IndexError:
        raise HTTPException(status_code=404, detail="no such log entry")


@app.get("/log/entries_for_id/{pid}")
def log_entries_for_id(pid: int, viewer_session: str | None = None):
    reg = _branch_for(viewer_session)
    return {"entries": reg.entries_for_id(pid)}


@app.get("/log/entries")
def log_entries(offset: int = 0, limit: int = 200):
    """The full public record, newest-first -- what the GUI's "Public
    record" tab shows. This is everything the log holds; nothing here is
    private (that's the whole point of a commitment, not the raw value)."""
    total = REGISTRY.size()
    end = max(total - offset, 0)
    start = max(end - limit, 0)
    page = REGISTRY.entries[start:end]
    page = list(reversed(page))
    return {"total": total, "offset": offset, "limit": limit, "entries": page}


@app.get("/log/inclusion/{index}")
def log_inclusion(index: int, tree_size: int | None = None, viewer_session: str | None = None):
    reg = _branch_for(viewer_session)
    try:
        proof = reg.inclusion_proof(index, tree_size)
    except IndexError:
        raise HTTPException(status_code=404, detail="no such log entry")
    return {"index": index, "tree_size": tree_size or reg.size(), "proof": proof}


@app.get("/log/consistency")
def log_consistency(old_size: int, new_size: int | None = None, viewer_session: str | None = None):
    reg = _branch_for(viewer_session)
    proof = reg.consistency_proof(old_size, new_size)
    return {"old_size": old_size, "new_size": new_size or reg.size(), "proof": proof}


@app.post("/log/clear")
def clear_log():
    log.clear()
    return {"ok": True}


@app.get("/events")
async def events(request: Request):
    return StreamingResponse(log.sse_stream(request), media_type="text/event-stream")


static_dir = os.path.join(os.path.dirname(__file__), "static")
shared_dir = os.path.join(config.ROOT, "common", "shared_static")
app.mount("/shared", StaticFiles(directory=shared_dir), name="shared")


@app.get("/")
def index():
    return FileResponse(os.path.join(static_dir, "index.html"))


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=config.DH_PORT)
