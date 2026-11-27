"""One-time setup (not part of the live demo): trains a logistic regression
on Titanic, exports it to ONNX with two extra zero-weighted input columns
(id, salt) per the validated feasibility spike (prototype/spike/), then runs
ezkl's full offline setup (gen_settings -> compile -> get_srs -> setup) to
produce the approved circuit's pk.key/vk.key. Also builds a second, genuinely
different "rogue" model/circuit (different weights, independent trusted
setup) for the Model Owner's model-substitution attack toggle.
"""
import json
import os
import sys

import ezkl
import numpy as np
import torch
import torch.nn as nn

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common import config
from common.ezkl_run import run_ezkl

torch.manual_seed(0)


class LogReg(nn.Module):
    def __init__(self, n_total):
        super().__init__()
        self.linear = nn.Linear(n_total, 1, bias=True)

    def forward(self, x):
        return torch.sigmoid(self.linear(x))


def load_dataset():
    with open(config.PASSENGERS_PATH) as f:
        data = json.load(f)
    X = np.array([p["features"] for p in data["passengers"].values()], dtype=np.float32)
    y = np.array([p["label"] for p in data["passengers"].values()], dtype=np.float32)
    return X, y


def train_real_weights(X, y, n_real, epochs=300, lr=0.5):
    model = LogReg(n_real)
    opt = torch.optim.Adam(model.parameters(), lr=lr)
    loss_fn = nn.BCELoss()
    X_t = torch.tensor(X)
    y_t = torch.tensor(y).unsqueeze(1)
    for _ in range(epochs):
        opt.zero_grad()
        pred = model(X_t)
        loss = loss_fn(pred, y_t)
        loss.backward()
        opt.step()
    with torch.no_grad():
        acc = ((model(X_t) > 0.5).float() == y_t).float().mean().item()
    print(f"Training accuracy: {acc:.3f}")
    return model.linear.weight.detach().clone(), model.linear.bias.detach().clone()


def export_with_id_salt(weight_real, bias, onnx_path):
    n_real = weight_real.shape[1]
    n_total = n_real + 2
    full_weight = torch.zeros(1, n_total)
    full_weight[0, :n_real] = weight_real
    model = LogReg(n_total)
    with torch.no_grad():
        model.linear.weight.copy_(full_weight)
        model.linear.bias.copy_(bias)
    model.eval()
    dummy = torch.randn(1, n_total)
    torch.onnx.export(model, dummy, onnx_path, input_names=["input"], output_names=["output"], opset_version=18)
    return model


def ezkl_setup(onnx_path, settings_path, compiled_path, pk_path, vk_path):
    run_args = ezkl.PyRunArgs()
    run_args.input_visibility = "hashed"
    run_args.output_visibility = "public"
    run_args.param_visibility = "fixed"
    run_ezkl(ezkl.gen_settings, onnx_path, settings_path, py_run_args=run_args)
    run_ezkl(ezkl.compile_circuit, onnx_path, compiled_path, settings_path)
    run_ezkl(ezkl.get_srs, settings_path)
    run_ezkl(ezkl.setup, compiled_path, vk_path, pk_path)
    with open(settings_path) as f:
        return json.load(f)


def main():
    os.makedirs(config.ARTIFACTS_DIR, exist_ok=True)
    X, y = load_dataset()
    n_real = X.shape[1]
    assert n_real == config.N_REAL_FEATURES

    print("Training approved model...")
    weight_real, bias = train_real_weights(X, y, n_real)
    export_with_id_salt(weight_real, bias, config.ONNX_PATH)
    np.save(os.path.join(config.ARTIFACTS_DIR, "weight.npy"), weight_real.numpy())
    np.save(os.path.join(config.ARTIFACTS_DIR, "bias.npy"), bias.numpy())
    print("Running ezkl setup for approved model (this takes a while)...")
    settings = ezkl_setup(
        config.ONNX_PATH, config.SETTINGS_PATH, config.COMPILED_PATH, config.PK_PATH, config.VK_PATH
    )
    print("Approved model settings:", json.dumps(settings["run_args"], indent=2))

    print("\nBuilding rogue model (different weights, independent trusted setup)...")
    torch.manual_seed(999)
    rogue_weight = weight_real.clone()
    rogue_weight = rogue_weight.roll(shifts=1, dims=1)  # cyclically-shifted weights, same shape
    export_with_id_salt(rogue_weight, bias, config.ROGUE_ONNX_PATH)
    print("Running ezkl setup for rogue model...")
    ezkl_setup(
        config.ROGUE_ONNX_PATH, config.ROGUE_SETTINGS_PATH, config.ROGUE_COMPILED_PATH,
        config.ROGUE_PK_PATH, config.ROGUE_VK_PATH,
    )

    print("\nDone. Artifacts in", config.ARTIFACTS_DIR)


if __name__ == "__main__":
    main()
