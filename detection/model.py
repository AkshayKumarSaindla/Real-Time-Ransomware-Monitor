import os
import joblib
import numpy as np


class RansomwareDetector:
    """Loads RandomForest model + optional scaler, predicts malicious vs benign."""

    def __init__(self, models_dir: str):
        self.models_dir = models_dir
        self.rf_model_path = os.path.join(models_dir, "ransomware_rf_model.pkl")
        self.scaler_path = os.path.join(models_dir, "feature_scaler.pkl")

        self.rf_model = None
        self.scaler = None
        self.feature_order = None

    def ensure_model_trained(self):
        if not os.path.exists(self.rf_model_path):
            raise FileNotFoundError(f"Missing model: {self.rf_model_path}")
        self.rf_model = joblib.load(self.rf_model_path)

        if os.path.exists(self.scaler_path):
            self.scaler = joblib.load(self.scaler_path)

        # feature order stored on model as attr if available
        self.feature_order = getattr(self.rf_model, "feature_names_in_", None)
        return self

    def predict(self, features: dict):
        """features: dict with keys matching expected feature names."""
        x = self._vectorize(features)

        if self.scaler is not None:
            x = self.scaler.transform(x)

        proba = None
        try:
            proba = self.rf_model.predict_proba(x)[0]
        except Exception:
            pass

        pred = self.rf_model.predict(x)[0]
        # Convention: 1=malicious, 0=benign
        is_malicious = bool(pred == 1)
        score = ""
        if proba is not None:
            # index 1 malicious probability
            score = float(proba[1]) if len(proba) > 1 else float(proba[0])

        return {
            "prediction": "malicious" if is_malicious else "benign",
            "score": score,
            "is_malicious": is_malicious,
        }

    def threat_level(self, malicious_score: float, recent_event_rate: float) -> str:
        """Simple threat level based on ML score + event burstiness."""
        s = float(malicious_score) if malicious_score not in (None, "") else 0.0
        r = float(recent_event_rate)

        # LOW/MEDIUM/HIGH thresholds
        if s >= 0.7 or r >= 8:
            return "HIGH"
        if s >= 0.35 or r >= 4:
            return "MEDIUM"
        return "LOW"

    def _vectorize(self, features: dict):
        # Expected features from FeatureExtractor
        expected = [
            "rapid_modifications_rate",
            "bulk_operations_count",
            "suspicious_process_flag",
            "registry_change_flag",
            "crypto_api_indicator",
            "file_size_bytes",
            "extension_risk",
        ]

        row = [features.get(k, 0.0) for k in expected]
        return np.array([row], dtype=float)

