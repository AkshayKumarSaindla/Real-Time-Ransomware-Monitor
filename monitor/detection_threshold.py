from dataclasses import dataclass


@dataclass
class ThreatThresholds:
    # If suspicious activity exceeds these thresholds, force HIGH threat.
    # These are evaluated using Extractor-derived event metrics.
    rapid_modifications_rate: float = 12.0
    bulk_operations_count: int = 80
    crypto_api_indicator: float = 1.0
    extension_risk: float = 0.85


