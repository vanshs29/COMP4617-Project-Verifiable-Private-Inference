"""Computes h_i = Poseidon(features ++ id ++ salt) exactly as the ezkl
circuit's `input_visibility: Hashed` gadget does internally -- so the Data
Holder (and the Querier, cross-checking) can compute the same commitment
the Model Owner's circuit produces, using only the public `input_scale`
from settings.json (no weights, no compiled circuit, no keys needed)."""
import ezkl

from .ezkl_run import run_ezkl


def compute_commitment(features: list[float], id_: int, salt: float, input_scale: int) -> str:
    full_input = [*features, float(id_), float(salt)]
    felts = [ezkl.float_to_felt(x, input_scale) for x in full_input]
    return run_ezkl(ezkl.poseidon_hash, felts)[0]
