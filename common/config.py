import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ARTIFACTS_DIR = os.path.join(ROOT, "artifacts")
DATA_DIR = os.path.join(ROOT, "data")

PASSENGERS_PATH = os.path.join(DATA_DIR, "passengers.json")

ONNX_PATH = os.path.join(ARTIFACTS_DIR, "model.onnx")
SETTINGS_PATH = os.path.join(ARTIFACTS_DIR, "settings.json")
COMPILED_PATH = os.path.join(ARTIFACTS_DIR, "model.compiled")
PK_PATH = os.path.join(ARTIFACTS_DIR, "pk.key")
VK_PATH = os.path.join(ARTIFACTS_DIR, "vk.key")

# A second, genuinely different circuit (different trained weights, same input
# quantization) used only by the Model Owner's "use substituted model" attack toggle.
ROGUE_ONNX_PATH = os.path.join(ARTIFACTS_DIR, "rogue_model.onnx")
ROGUE_SETTINGS_PATH = os.path.join(ARTIFACTS_DIR, "rogue_settings.json")
ROGUE_COMPILED_PATH = os.path.join(ARTIFACTS_DIR, "rogue_model.compiled")
ROGUE_PK_PATH = os.path.join(ARTIFACTS_DIR, "rogue_pk.key")
ROGUE_VK_PATH = os.path.join(ARTIFACTS_DIR, "rogue_vk.key")

DH_SCRATCH = os.path.join(ROOT, "_scratch", "data_holder")
MO_SCRATCH = os.path.join(ROOT, "_scratch", "model_owner")

DH_PORT = 8101
MO_PORT = 8102
# Overridable so manage.py can launch extra, independent Querier processes
# on other ports (e.g. for the equivocation demo's two-verifier setup).
V_PORT = int(os.environ.get("ZKML_V_PORT", 8103))

# A stable identity for *this* Querier process, independent of any
# browser-level session id. Two Querier processes talking to the same
# Data Holder must use distinct values here -- it's what the Data Holder's
# fork_log toggle keys its per-verifier branch routing on. Defaults to a
# name derived from the port, which is already unique per launched
# instance.
VERIFIER_ID = os.environ.get("ZKML_VERIFIER_ID", f"querier-{V_PORT}")

# Per-port, so multiple concurrently-running Querier processes don't race
# on the same scratch file (e.g. _incoming_proof.json during verification).
V_SCRATCH = os.path.join(ROOT, "_scratch", f"querier-{V_PORT}")

DH_URL = os.environ.get("ZKML_DH_URL", f"http://127.0.0.1:{DH_PORT}")
MO_URL = os.environ.get("ZKML_MO_URL", f"http://127.0.0.1:{MO_PORT}")
V_URL = os.environ.get("ZKML_V_URL", f"http://127.0.0.1:{V_PORT}")

# Demo-only shared secret: stands in for real service-to-service auth, gating
# Data Holder's /records/{id} endpoint to the Model Owner only.
INTERNAL_KEY = os.environ.get("ZKML_INTERNAL_KEY", "data-holder-to-model-owner-demo-key")
QUERIER_KEY = os.environ.get("ZKML_QUERIER_KEY", "querier-to-model-owner-demo-key")

FEATURE_ORDER = ["pclass", "sex", "age", "sibsp", "parch", "fare"]
N_REAL_FEATURES = len(FEATURE_ORDER)
# Input vector layout fed to the circuit: [*real_features, id, salt]
N_TOTAL_INPUTS = N_REAL_FEATURES + 2
