import os
import pickle

import numpy as np
import pandas as pd
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report


def _try_load_dataset(data_dir: str):
    # Attempt to use project-provided CSVs if present.
    candidates = [
        os.path.join(data_dir, "data_file.csv"),
        os.path.join(data_dir, "data_ransomware.csv"),
        os.path.join(data_dir, "data_benign.csv"),
        os.path.join(data_dir, "dataset.csv"),
    ]
    for p in candidates:
        if os.path.exists(p):
            return p
    return None


def _build_synthetic_dataset(n: int = 5000, seed: int = 42):
    rng = np.random.default_rng(seed)

    # Feature schema must match detection/model.py vectorize order.
    X = {
        "rapid_modifications_rate": rng.uniform(0, 12, size=n),
        "bulk_operations_count": rng.uniform(0, 300, size=n),
        "suspicious_process_flag": rng.integers(0, 2, size=n),
        "registry_change_flag": rng.integers(0, 2, size=n),
        "crypto_api_indicator": rng.integers(0, 2, size=n),
        "file_size_bytes": rng.uniform(0, 5_000_000, size=n),
        "extension_risk": rng.uniform(0, 1.0, size=n),
    }

    df = pd.DataFrame(X)

    # Label function: combine burstiness + flags.
    burst = df["rapid_modifications_rate"] + (df["bulk_operations_count"] / 30.0)
    flags = (
        2.5 * df["suspicious_process_flag"]
        + 2.0 * df["registry_change_flag"]
        + 2.5 * df["crypto_api_indicator"]
        + 1.5 * df["extension_risk"]
    )

    y = (burst + flags > 15).astype(int)
    df["benign"] = (y == 0).astype(int)

    # training script in this project uses 1=malicious convention per model.py
    # We'll store malicious label as 1.
    df["malicious"] = y
    return df


def _train_and_save(models_dir: str, data_dir: str):
    os.makedirs(models_dir, exist_ok=True)

    dataset_path = _try_load_dataset(data_dir)

    # Our model expects numeric features; original MLRD csv columns differ.
    # Therefore we always train on synthetic dataset matching our feature schema,
    # but if a compatible dataset exists (with our columns), we use it.
    feature_cols = [
        "rapid_modifications_rate",
        "bulk_operations_count",
        "suspicious_process_flag",
        "registry_change_flag",
        "crypto_api_indicator",
        "file_size_bytes",
        "extension_risk",
    ]

    df = None
    if dataset_path:
        try:
            tmp = pd.read_csv(dataset_path)
            if all(c in tmp.columns for c in feature_cols):
                df = tmp.copy()
        except Exception:
            df = None

    if df is None:
        df = _build_synthetic_dataset(n=8000)

    # label: 1=malicious, 0=benign
    if "malicious" in df.columns:
        y = df["malicious"].values.astype(int)
    elif "benign" in df.columns:
        y = (df["benign"].values == 0).astype(int)
    else:
        raise RuntimeError("Dataset must include 'malicious' or 'benign' label.")

    X = df[feature_cols].values.astype(float)

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train)
    X_test_s = scaler.transform(X_test)

    rf = RandomForestClassifier(
        n_estimators=200,
        random_state=42,
        n_jobs=-1,
        class_weight="balanced",
    )
    rf.fit(X_train_s, y_train)

    preds = rf.predict(X_test_s)
    print(classification_report(y_test, preds, digits=4))

    # Save artifacts
    model_out = os.path.join(models_dir, "ransomware_rf_model.pkl")
    scaler_out = os.path.join(models_dir, "feature_scaler.pkl")

    joblib.dump(rf, model_out)
    joblib.dump(scaler, scaler_out)

    # Attach feature names for ordering/debug
    rf.feature_names_in_ = np.array(feature_cols)
    joblib.dump(rf, model_out)

    print(f"[+] Saved model: {model_out}")
    print(f"[+] Saved scaler: {scaler_out}")


def main():
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    data_dir = os.path.join(base_dir, "data")
    models_dir = os.path.join(base_dir, "models")

    _train_and_save(models_dir=models_dir, data_dir=data_dir)


if __name__ == "__main__":
    main()

