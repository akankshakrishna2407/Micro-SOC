
from dataclasses import dataclass, field, asdict
from typing import Optional
from datetime import datetime, timezone
import uuid


@dataclass
class Alert:
    alert_id: str
    timestamp: str
    source_ip: str
    destination_ip: str
    attack_type: str
    severity: str
    confidence: float
    description: str

    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None

    raw_log: dict = field(default_factory=dict)
    recommended_action: str = "Investigate alert"
    status: str = "New"

    def __post_init__(self):
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("Confidence must be between 0 and 1")

        allowed_severities = {"Low", "Medium", "High", "Critical"}

        if self.severity not in allowed_severities:
            raise ValueError(
                f"Severity must be one of {allowed_severities}"
            )

    def to_dict(self):
        return asdict(self)


def create_alert(
    source_ip,
    destination_ip,
    attack_type,
    severity,
    confidence,
    description,
    timestamp=None,
    source_port=None,
    destination_port=None,
    protocol=None,
    raw_log=None,
    recommended_action="Investigate alert",
    status="New"
):
    if timestamp is None:
        timestamp = datetime.now(timezone.utc).isoformat()

    return Alert(
        alert_id=str(uuid.uuid4()),
        timestamp=timestamp,
        source_ip=source_ip,
        destination_ip=destination_ip,
        attack_type=attack_type,
        severity=severity,
        confidence=confidence,
        description=description,
        source_port=source_port,
        destination_port=destination_port,
        protocol=protocol,
        raw_log=raw_log or {},
        recommended_action=recommended_action,
        status=status
    )
