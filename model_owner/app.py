"""Model Owner: holds the trained weights, compiled circuit, and proving
key. On request, fetches a passenger's features from the Data Holder, runs
inference inside the ZK circuit (id and salt folded into the same Poseidon
commitment the circuit publishes), and returns a proof + prediction -- never
the raw record, never the weights.
"""
import hashlib
import json
import os
import sys
import time

import ezkl
import requests
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common import config, crypto
from common.ezkl_run import run_ezkl
from common.live_log import LiveLog

app = FastAPI(title="Model Owner")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

log = LiveLog()
os.makedirs(config.MO_SCRATCH, exist_ok=True)

with open(config.SETTINGS_PATH) as f:
    SETTINGS = json.load(f)
OUTPUT_SCALE = SETTINGS["model_output_scales"][0]

SK, PK = crypto.generate_keypair()


def _vk_fingerprint(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


APPROVED_VK_FINGERPRINT = _vk_fingerprint(config.VK_PATH)
_model_registry_entry = {
    "role": "approved_model",
    "vk_fingerprint": APPROVED_VK_FINGERPRINT,
    "pubkey": crypto.pubkey_hex(PK),
}
_model_registry_entry["signature"] = crypto.sign(SK, _model_registry_entry)

log.emit(
    "Started up. Ready to make predictions with the approved model.",
    f"Starting up. Approved model vk fingerprint: {APPROVED_VK_FINGERPRINT[:16]}...",
)
log.emit(
    "Created a secure signing key.",
    f"Signing keypair generated: pubkey {crypto.pubkey_hex(PK)[:16]}...",
)

# Attack toggle: "use substituted model" (ATTACKS.md A4 / G4). One-shot --
# arming it changes only the NEXT /predict call to actually run inference
# and prove using a genuinely different, independently-trained circuit
# (different weight values, same input quantization/shape), while the
# response still CLAIMS the approved model was used (the lie travels on
# the wire, same as DH's toggles) -- only this process's own live log
# narrates what it actually did.
_use_rogue_model: dict = {"enabled": False}


def _fetch_record(pid: int) -> dict:
    try:
        resp = requests.post(
            f"{config.DH_URL}/internal/records/{pid}",
            headers={"X-Internal-Key": config.INTERNAL_KEY},
            timeout=10,
        )
    except requests.RequestException as exc:
        raise HTTPException(status_code=503, detail=f"Data Holder unreachable: {exc}")
    if resp.status_code == 404:
        raise HTTPException(status_code=404, detail=f"Unknown passenger id: {pid}")
    resp.raise_for_status()
    return resp.json()


@app.get("/health")
def health():
    return {"status": "ok", "role": "model_owner"}


@app.get("/model_registry")
def model_registry():
    return _model_registry_entry


@app.get("/toggle/rogue_model")
def get_rogue_model_toggle():
    return dict(_use_rogue_model)


@app.post("/toggle/rogue_model")
def set_rogue_model_toggle(enabled: bool):
    _use_rogue_model["enabled"] = enabled
    if enabled:
        log.emit(
            "(Attack toggle armed) The next prediction will actually be computed and proved using a "
            "different, unapproved model -- but will still be reported as the approved one.",
            "[toggle] rogue_model ARMED: next /predict call will use ROGUE_COMPILED_PATH/ROGUE_PK_PATH "
            "while still claiming vk_fingerprint=APPROVED.",
            level="attack",
        )
    else:
        log.emit("(Attack toggle disarmed.)", "[toggle] rogue_model disarmed.", level="attack")
    return dict(_use_rogue_model)


@app.post("/predict")
def predict(pid: int, x_querier_key: str = Header(default=None)):
    if x_querier_key != config.QUERIER_KEY:
        raise HTTPException(status_code=401, detail="missing or invalid querier key")

    use_rogue = _use_rogue_model["enabled"]
    _use_rogue_model["enabled"] = False  # one-shot

    steps = []

    t0 = time.monotonic()
    record = _fetch_record(pid)
    steps.append({"host": "data_holder", "action": "serve_record",
                  "detail": f"Fetched features for id={pid} from Data Holder.",
                  "duration_ms": round((time.monotonic() - t0) * 1000, 1)})
    log.emit(
        f"Got passenger {pid}'s data from the Data Holder.",
        f"Fetched record for id={pid} from Data Holder (epoch {record['epoch']}).",
    )

    compiled_path = config.ROGUE_COMPILED_PATH if use_rogue else config.COMPILED_PATH
    pk_path = config.ROGUE_PK_PATH if use_rogue else config.PK_PATH

    full_input = [*record["features"], float(pid), record["salt"]]
    input_path = os.path.join(config.MO_SCRATCH, f"input_{pid}.json")
    witness_path = os.path.join(config.MO_SCRATCH, f"witness_{pid}.json")
    proof_path = os.path.join(config.MO_SCRATCH, f"proof_{pid}.json")
    with open(input_path, "w") as f:
        json.dump({"input_data": [full_input]}, f)

    t0 = time.monotonic()
    run_ezkl(ezkl.gen_witness, input_path, compiled_path, witness_path)
    steps.append({"host": "model_owner", "action": "gen_witness",
                  "detail": "Ran the private input through the circuit to produce a witness.",
                  "duration_ms": round((time.monotonic() - t0) * 1000, 1)})
    if use_rogue:
        log.emit(
            f"Secretly used a different, unapproved model to compute passenger {pid}'s prediction.",
            f"[ATTACK] Generated witness for id={pid} using ROGUE_COMPILED_PATH instead of the "
            "approved circuit (rogue_model toggle, one-shot, now disarmed).",
            level="attack",
        )
    else:
        log.emit(
            f"Ran the prediction calculation privately for passenger {pid}.",
            f"Generated witness for id={pid}.",
        )

    with open(witness_path) as f:
        witness = json.load(f)
    input_commitment = witness["processed_inputs"]["poseidon_hash"][0]
    prediction = ezkl.felt_to_float(witness["outputs"][0][0], OUTPUT_SCALE)

    t0 = time.monotonic()
    run_ezkl(ezkl.prove, witness_path, compiled_path, pk_path, proof_path)
    prove_ms = round((time.monotonic() - t0) * 1000, 1)
    steps.append({"host": "model_owner", "action": "prove",
                  "detail": "Generated a zk-SNARK proof of correct inference, revealing neither the input nor the weights.",
                  "duration_ms": prove_ms})
    log.emit(
        f"Finished the prediction for passenger {pid} and created a proof it was done correctly, "
        "without revealing the data or the model.",
        f"Proved id={pid} in {prove_ms:.0f} ms. Prediction={prediction:.4f}, commitment={input_commitment[:16]}...",
        level="ok",
    )

    with open(proof_path) as f:
        proof = json.load(f)

    return {
        "id": pid,
        "prediction": prediction,
        "proof": proof,
        "input_commitment": input_commitment,
        # Always CLAIMS the approved model, even when use_rogue is true -- the
        # lie travels on the wire untouched; only this process's own live log
        # (above) admits what actually happened. The Querier must catch this
        # from the proof's own cryptographic validity, not from any claim.
        "vk_fingerprint": APPROVED_VK_FINGERPRINT,
        "steps": steps,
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

    uvicorn.run(app, host="127.0.0.1", port=config.MO_PORT)
