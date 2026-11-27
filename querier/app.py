"""Querier: requests a prediction for a passenger id, then runs the full
verifier checklist from SYSTEM-DESIGN.md §6 before accepting it --
cryptographic proof verification, registry-log inclusion, STH consistency
(against its own previously cached STH, per session), and a commitment
match between the proof and the registry entry. Also exposes an "auditor"
action that runs just the log-consistency check, independent of any query.

Every checklist step carries both a plain-language description (shown by
default) and a technical one (shown when the GUI's technical toggle is on)
-- see common/live_log.py for the same pattern applied to the live log.
"""
import hashlib
import json
import os
import sys
import time
import uuid

import ezkl
import requests
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common import config, crypto, merkle
from common.ezkl_run import run_ezkl
from common.live_log import LiveLog

app = FastAPI(title="Querier")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

log = LiveLog()
os.makedirs(config.V_SCRATCH, exist_ok=True)


def _vk_fingerprint(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


# Bootstrap trust: pin the Model Owner's approved vk fingerprint once, out of
# band, same as any PKI-style honest-setup assumption (ATTACKS.md §8 item 2).
_mo_registry = requests.get(f"{config.MO_URL}/model_registry", timeout=10).json()
APPROVED_VK_FINGERPRINT = _mo_registry["vk_fingerprint"]
LOCAL_VK_FINGERPRINT = _vk_fingerprint(config.VK_PATH)

log.emit(
    "Started up and pinned the approved model as trusted.",
    f"Startup: pinned Model Owner's approved vk fingerprint {APPROVED_VK_FINGERPRINT[:16]}...",
)
if APPROVED_VK_FINGERPRINT != LOCAL_VK_FINGERPRINT:
    log.emit(
        "WARNING: the approved model doesn't match what's on disk here.",
        "WARNING: pinned vk fingerprint does not match local vk.key!",
        level="error",
    )

# Same bootstrap-trust pattern for the Data Holder's signing key, used below
# to verify Sig_DH on every registry entry and STH -- SYSTEM-DESIGN.md §6
# step 1 requires this; it is not implied by inclusion/consistency alone
# (those prove an entry is *in the log*, not that the Data Holder actually
# signed it rather than, say, the log operator fabricating one).
DH_PUBKEY_HEX = requests.get(f"{config.DH_URL}/log/pubkey", timeout=10).json()["pubkey"]
DH_PUBKEY = crypto.pubkey_from_hex(DH_PUBKEY_HEX)
log.emit(
    "Pinned the Data Holder's signing key as trusted.",
    f"Startup: pinned Data Holder's signing pubkey {DH_PUBKEY_HEX[:16]}...",
)

# Per-session cached STH, so repeated visits from the same browser session
# can detect a forked/equivocating log against their OWN prior history.
_session_sth: dict[str, dict] = {}

# Per-session record of ids this session has actually verified and accepted
# -- deliberately NOT a mirror of the whole Data Holder log. The Querier
# only ever learns about an id it has queried; the "Public record" tab
# shows exactly that limited, session-scoped view, not DH's full log (that
# distinction is the point: ask DH directly if you want the whole log).
_session_known: dict[str, dict[int, dict]] = {}


def _get_session(sid: str | None) -> str:
    return sid or "default"


@app.get("/health")
def health():
    return {
        "status": "ok",
        "role": "querier",
        "verifier_id": config.VERIFIER_ID,
        "approved_vk_fingerprint": APPROVED_VK_FINGERPRINT,
    }


@app.get("/known")
def known(session_id: str | None = None):
    sid = _get_session(session_id)
    return {
        "session_id": sid,
        "cached_sth": _session_sth.get(sid),
        "known_ids": sorted(_session_known.get(sid, {}).values(), key=lambda e: e["id"]),
    }


@app.get("/passengers")
def list_passengers():
    resp = requests.get(f"{config.DH_URL}/passengers", timeout=10)
    return resp.json()


@app.post("/session/new")
def new_session():
    sid = uuid.uuid4().hex[:12]
    return {"session_id": sid}


def _verify_signed(obj: dict, pubkey) -> bool:
    payload = {k: v for k, v in obj.items() if k != "signature"}
    return crypto.verify(pubkey, payload, obj.get("signature", ""))


def _verify_proof_crypto(proof: dict) -> bool:
    proof_path = os.path.join(config.V_SCRATCH, "_incoming_proof.json")
    with open(proof_path, "w") as f:
        json.dump(proof, f)
    try:
        return run_ezkl(ezkl.verify, proof_path, config.SETTINGS_PATH, config.VK_PATH)
    except RuntimeError:
        return False


@app.post("/query/{pid}")
def query(pid: int, session_id: str | None = None):
    sid = _get_session(session_id)
    steps = []

    def step(host, action, simple, technical=None, ok=None, level="info"):
        steps.append({"host": host, "action": action, "simple": simple, "technical": technical or simple, "ok": ok})
        log.emit(simple, f"[{host}] {technical or simple}", level=level)

    step("querier", "request", f"Asking the Model Owner for a prediction on passenger {pid}.",
         f"Requesting inference on id={pid} from Model Owner.")

    t0 = time.monotonic()
    resp = requests.post(
        f"{config.MO_URL}/predict", params={"pid": pid},
        headers={"X-Querier-Key": config.QUERIER_KEY}, timeout=60,
    )
    if resp.status_code >= 400:
        detail = resp.json().get("detail", resp.text)
        step("querier", "reject", f"The Model Owner could not provide a prediction: {detail}",
             f"Model Owner request failed: {detail}", ok=False, level="error")
        return {"accepted": False, "reason": detail, "steps": steps}
    mo_resp = resp.json()
    round_trip_ms = round((time.monotonic() - t0) * 1000)
    step("querier", "predict_response", "Got back a prediction and a proof that it was computed correctly.",
         f"Received prediction + proof for id={pid} ({round_trip_ms} ms round trip).")

    # Step 1: cryptographic verification of the proof itself.
    crypto_ok = _verify_proof_crypto(mo_resp["proof"])
    step("querier", "verify_proof",
         f"Checked that the proof is mathematically valid: {'yes' if crypto_ok else 'NO'}.",
         f"Cryptographic proof verification against pinned vk.key: {'PASS' if crypto_ok else 'FAIL'}.",
         ok=crypto_ok, level="ok" if crypto_ok else "error")
    if not crypto_ok:
        return {"accepted": False, "reason": "proof failed cryptographic verification", "steps": steps}

    # Step 2: model-identity check -- the vk the Model Owner claims to have
    # used must match the pinned one (exact-bytes, not shape).
    vk_match = mo_resp["vk_fingerprint"] == APPROVED_VK_FINGERPRINT
    step("querier", "check_model_identity",
         f"Checked that the approved model was actually used: {'yes' if vk_match else 'NO'}.",
         f"Model-identity check (claimed vk {mo_resp['vk_fingerprint'][:12]}... vs pinned {APPROVED_VK_FINGERPRINT[:12]}...): "
         f"{'MATCH' if vk_match else 'MISMATCH'}.", ok=vk_match, level="ok" if vk_match else "error")
    if not vk_match:
        return {"accepted": False, "reason": "model identity does not match the approved model", "steps": steps}

    # Step 3: fetch the registry entry directly from the log -- never from MO.
    # viewer_session (this Querier PROCESS's own stable VERIFIER_ID, not the
    # browser's session id) is passed through on every DH log-read call
    # below so that, if the Data Holder's fork_log toggle is armed, this
    # process consistently sees whichever branch it's pinned to -- two
    # browser tabs hitting the same Querier process always see the same
    # branch; two independent Querier processes (manage.py launch-querier)
    # can be pinned to different ones.
    entries_resp = requests.get(
        f"{config.DH_URL}/log/entries_for_id/{pid}", params={"viewer_session": config.VERIFIER_ID}, timeout=10,
    ).json()
    entries = entries_resp["entries"]
    step("querier", "fetch_registry_entries",
         f"Looked up passenger {pid} in the Data Holder's public record ({len(entries)} version(s) found).",
         f"Fetched {len(entries)} logged entry(ies) for id={pid} directly from the Data Holder's log.")
    if not entries:
        step("querier", "reject", f"No public record exists for passenger {pid}.",
             f"No logged registry entry for id={pid}.", ok=False, level="error")
        return {"accepted": False, "reason": "no logged registry entry for this id", "steps": steps}

    # Step 4: fetch a fresh STH, check it's genuinely signed by the Data
    # Holder, then check consistency against this session's own cached STH
    # (equivocation detection).
    sth = requests.get(f"{config.DH_URL}/sth", params={"viewer_session": config.VERIFIER_ID}, timeout=10).json()
    sth_sig_ok = _verify_signed(sth, DH_PUBKEY)
    step("querier", "check_sth_signature",
         f"Checked that the public record snapshot really is from the Data Holder: {'yes' if sth_sig_ok else 'NO'}.",
         f"STH signature by Data Holder: {'VALID' if sth_sig_ok else 'INVALID'}.",
         ok=sth_sig_ok, level="ok" if sth_sig_ok else "error")
    if not sth_sig_ok:
        return {"accepted": False, "reason": "Signed Tree Head signature does not verify against the Data Holder's pinned pubkey", "steps": steps}

    cached = _session_sth.get(sid)
    if cached is not None and cached["size"] != sth["size"]:
        m, n = cached["size"], sth["size"]
        if m <= n:
            cp = requests.get(
                f"{config.DH_URL}/log/consistency",
                params={"old_size": m, "new_size": n, "viewer_session": config.VERIFIER_ID}, timeout=10,
            ).json()
            consistent = merkle.verify_consistency(
                m, n, merkle.unhex(cached["root"]), merkle.unhex(sth["root"]),
                [merkle.unhex(h) for h in cp["proof"]],
            )
        else:
            consistent = False
        step("querier", "check_log_consistency",
             f"Checked the public record hasn't been secretly rewritten since last time: "
             f"{'all consistent' if consistent else 'INCONSISTENT -- something looks wrong'}.",
             f"Session's cached STH (size {m}) vs. fresh STH (size {n}): {'CONSISTENT' if consistent else 'INCONSISTENT -- possible log fork/equivocation'}.",
             ok=consistent, level="ok" if consistent else "error")
        if not consistent:
            return {"accepted": False, "reason": "registry log is not consistent with this session's cached history (possible equivocation)", "steps": steps}
    elif cached is not None:
        step("querier", "check_log_consistency", "Nothing new in the public record since last time.",
             "Fresh STH identical in size to session's cached STH; nothing new to check.")
    else:
        step("querier", "check_log_consistency", "First time checking the public record this session; remembering it for next time.",
             "No cached STH yet for this session; trusting this STH as the starting point.")
    _session_sth[sid] = sth

    # Step 5: for each candidate entry, check it's genuinely signed by the
    # Data Holder AND included under the fresh STH, then take the one with
    # the highest epoch among those that pass both -- the Querier determines
    # "current" itself, never trusting a claim. Signature and inclusion are
    # deliberately both required: inclusion alone only proves an entry is in
    # the log, not that the Data Holder is the one who put it there.
    valid_entries = []
    unsigned_count = 0
    for e in entries:
        if not _verify_signed(e, DH_PUBKEY):
            unsigned_count += 1
            continue
        inc = requests.get(
            f"{config.DH_URL}/log/inclusion/{e['index']}",
            params={"tree_size": sth["size"], "viewer_session": config.VERIFIER_ID}, timeout=10,
        ).json()
        leaf = merkle.leaf_hash(crypto.canonical_bytes(e))
        ok = merkle.verify_inclusion(leaf, e["index"], sth["size"], [merkle.unhex(h) for h in inc["proof"]], merkle.unhex(sth["root"]))
        if ok:
            valid_entries.append(e)
    simple_detail = (
        f"Confirmed {len(valid_entries)}/{len(entries)} version(s) of passenger {pid}'s record are genuinely "
        "and verifiably part of the public log."
    )
    technical_detail = f"{len(valid_entries)}/{len(entries)} entries verified as signed by the Data Holder and included under the current STH (size {sth['size']})."
    if unsigned_count:
        simple_detail += f" ({unsigned_count} failed the signature check.)"
        technical_detail += f" {unsigned_count} entry(ies) failed signature verification."
    step("querier", "check_inclusion", simple_detail, technical_detail, ok=len(valid_entries) > 0, level="ok" if valid_entries else "error")
    if not valid_entries:
        return {"accepted": False, "reason": "no registry entry for this id has a valid signature + inclusion proof under the current STH", "steps": steps}

    current_entry = max(valid_entries, key=lambda e: e["epoch"])
    step("querier", "determine_current",
         f"Found the most up-to-date version of passenger {pid}'s record (version {current_entry['epoch']}).",
         f"Current entry for id={pid}: epoch={current_entry['epoch']}, commitment={current_entry['commitment'][:16]}... "
         f"(determined by the Querier itself from the log, not from any party's claim).")

    # Step 6: the proof's own public commitment must match the registry's.
    commitment_match = mo_resp["input_commitment"] == current_entry["commitment"]
    step("querier", "check_commitment",
         f"Checked the data actually used in the prediction matches what's on public record: "
         f"{'yes' if commitment_match else 'NO'}.",
         f"Proof's input-commitment ({mo_resp['input_commitment'][:16]}...) vs. registered commitment "
         f"({current_entry['commitment'][:16]}...): {'MATCH' if commitment_match else 'MISMATCH'}.",
         ok=commitment_match, level="ok" if commitment_match else "error")
    if not commitment_match:
        return {
            "accepted": False,
            "reason": "the proof's input commitment does not match the current registry entry for this id "
                      "(wrong data used, stale entry, or an unlogged/shadow entry)",
            "steps": steps,
        }

    step("querier", "accept", f"Accepted. Prediction for passenger {pid}: {mo_resp['prediction']:.4f}",
         level="ok")
    _session_known.setdefault(sid, {})[pid] = {
        "id": pid,
        "epoch": current_entry["epoch"],
        "commitment": current_entry["commitment"],
        "prediction": mo_resp["prediction"],
    }
    return {
        "accepted": True,
        "id": pid,
        "prediction": mo_resp["prediction"],
        "epoch": current_entry["epoch"],
        "steps": steps,
    }


@app.post("/audit")
def audit(session_id: str | None = None):
    """Run just the log-consistency check -- the Querier acting as an
    independent auditor of the Data Holder's public log, with no query."""
    sid = _get_session(session_id)
    sth = requests.get(f"{config.DH_URL}/sth", params={"viewer_session": config.VERIFIER_ID}, timeout=10).json()
    log.emit(
        "Checked in on the Data Holder's public record.",
        f"[audit] Fetched current STH: size={sth['size']}, root={sth['root'][:16]}...",
    )
    if not _verify_signed(sth, DH_PUBKEY):
        log.emit(
            "The public record snapshot does NOT appear to genuinely be from the Data Holder.",
            "[audit] STH signature does NOT verify against the Data Holder's pinned pubkey.",
            level="error",
        )
        return {"consistent": False, "note": "STH signature invalid", "sth": sth}
    cached = _session_sth.get(sid)
    if cached is None:
        _session_sth[sid] = sth
        log.emit(
            "First check this session; remembering this as the baseline to compare future checks against.",
            "[audit] No prior cached STH for this session; recording this as the baseline.",
        )
        return {"consistent": True, "note": "baseline recorded", "sth": sth}
    if cached["size"] == sth["size"]:
        consistent = cached["root"] == sth["root"]
    else:
        m, n = min(cached["size"], sth["size"]), max(cached["size"], sth["size"])
        root_m = cached["root"] if cached["size"] == m else sth["root"]
        root_n = sth["root"] if cached["size"] == m else cached["root"]
        cp = requests.get(
            f"{config.DH_URL}/log/consistency",
            params={"old_size": m, "new_size": n, "viewer_session": config.VERIFIER_ID}, timeout=10,
        ).json()
        consistent = merkle.verify_consistency(
            m, n, merkle.unhex(root_m), merkle.unhex(root_n), [merkle.unhex(h) for h in cp["proof"]],
        )
    level = "ok" if consistent else "error"
    log.emit(
        f"Public record is {'consistent with' if consistent else 'INCONSISTENT with -- possible tampering'} "
        "what was seen last time.",
        f"[audit] Consistency vs. cached STH (size {cached['size']}): {'CONSISTENT' if consistent else 'INCONSISTENT -- equivocation detected'}.",
        level=level,
    )
    if consistent:
        _session_sth[sid] = sth
    return {"consistent": consistent, "cached": cached, "fresh": sth}


@app.get("/audit/compare_verifiers")
def audit_compare_verifiers(verifier_a: str, verifier_b: str):
    """The actual demonstration of the equivocation gap: fetch what two
    named verifiers (their VERIFIER_ID, e.g. 'querier-8103' -- normally
    two distinct Querier *processes*, each with its own stable identity
    independent of any browser session) are each independently being
    shown, right now, and compare side by side. Neither verifier's own
    checklist (query or /audit above) can ever catch a split view on its
    own -- each branch is internally self-consistent -- so this is the
    one place a fork becomes visible at all, and only because it is
    deliberately comparing two verifiers' views, which
    SYSTEM-DESIGN.md's gossip/anchoring mechanism exists to do
    automatically and this prototype deliberately does not implement
    (PROTOTYPE-DESIGN.md Decision 3). Callable from any Querier process --
    it just proxies two DH reads, it isn't tied to this process's own
    identity."""
    sth_a = requests.get(f"{config.DH_URL}/sth", params={"viewer_session": verifier_a}, timeout=10).json()
    sth_b = requests.get(f"{config.DH_URL}/sth", params={"viewer_session": verifier_b}, timeout=10).json()
    sig_a_ok = _verify_signed(sth_a, DH_PUBKEY)
    sig_b_ok = _verify_signed(sth_b, DH_PUBKEY)
    same_size = sth_a["size"] == sth_b["size"]
    same_root = sth_a["root"] == sth_b["root"]
    forked = sig_a_ok and sig_b_ok and same_size and not same_root

    if forked:
        log.emit(
            f"Compared what verifiers '{verifier_a}' and '{verifier_b}' are each being shown right now: "
            "same size, but genuinely different content. The Data Holder is presenting two different "
            "'current' truths to two verifiers who never compared notes -- neither one could have "
            "found this on its own.",
            f"[audit:compare] size A={sth_a['size']} B={sth_b['size']} (EQUAL); root A={sth_a['root'][:16]}... "
            f"B={sth_b['root'][:16]}... (DIFFERENT) -- FORK DETECTED, visible only by comparing verifiers "
            "side by side.",
            level="error",
        )
    else:
        log.emit(
            f"Compared verifiers '{verifier_a}' and '{verifier_b}': no fork detected.",
            f"[audit:compare] size A={sth_a['size']} B={sth_b['size']}; root A={sth_a['root'][:16]}... "
            f"B={sth_b['root'][:16]}...; signatures valid A={sig_a_ok} B={sig_b_ok}.",
        )
    return {
        "forked": forked,
        "same_size": same_size,
        "same_root": same_root,
        "verifier_a": {"verifier_id": verifier_a, "sth": sth_a, "signature_valid": sig_a_ok},
        "verifier_b": {"verifier_id": verifier_b, "sth": sth_b, "signature_valid": sig_b_ok},
    }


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

    uvicorn.run(app, host="127.0.0.1", port=config.V_PORT)
