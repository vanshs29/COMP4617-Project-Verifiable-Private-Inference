"""One-time data prep (not part of the live demo): downloads Titanic,
cleans/encodes/scales it into exactly the feature vector the circuit
expects, and writes passengers.json. Run once before training the model.
"""
import json
import os
import sys
import urllib.request

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.config import FEATURE_ORDER, PASSENGERS_PATH

RAW_URL = "https://raw.githubusercontent.com/datasciencedojo/datasets/master/titanic.csv"
RAW_PATH = os.path.join(os.path.dirname(__file__), "titanic_raw.csv")


def download():
    if not os.path.exists(RAW_PATH):
        urllib.request.urlretrieve(RAW_URL, RAW_PATH)
    return pd.read_csv(RAW_PATH)


def main():
    df = download()
    df["Sex"] = (df["Sex"] == "male").astype(float)
    df["Age"] = df["Age"].fillna(df["Age"].median())
    df["Fare"] = df["Fare"].fillna(df["Fare"].median())

    raw_features = df[["Pclass", "Sex", "Age", "SibSp", "Parch", "Fare"]].to_numpy(dtype=np.float64)
    assert list(FEATURE_ORDER) == ["pclass", "sex", "age", "sibsp", "parch", "fare"]

    mean = raw_features.mean(axis=0)
    std = raw_features.std(axis=0)
    std[std == 0] = 1.0
    scaled = (raw_features - mean) / std

    passengers = {}
    for row, (_, raw_row) in zip(scaled, df.iterrows()):
        pid = int(raw_row["PassengerId"])
        passengers[str(pid)] = {
            "features": [float(x) for x in row],
            "label": int(raw_row["Survived"]),
            "raw_fields": {
                "name": str(raw_row["Name"]),
                "pclass": int(raw_row["Pclass"]),
                "sex": "male" if raw_row["Sex"] == 1.0 else "female",
                "age": float(raw_row["Age"]),
                "sibsp": int(raw_row["SibSp"]),
                "parch": int(raw_row["Parch"]),
                "fare": float(raw_row["Fare"]),
            },
        }

    out = {
        "feature_order": FEATURE_ORDER,
        "scaler_mean": [float(x) for x in mean],
        "scaler_std": [float(x) for x in std],
        "passengers": passengers,
    }
    os.makedirs(os.path.dirname(PASSENGERS_PATH), exist_ok=True)
    with open(PASSENGERS_PATH, "w") as f:
        json.dump(out, f, indent=2)
    print(f"Wrote {len(passengers)} passengers to {PASSENGERS_PATH}")


if __name__ == "__main__":
    main()
