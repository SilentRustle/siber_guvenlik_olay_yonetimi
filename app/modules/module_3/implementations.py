import ipaddress
import re
from datetime import datetime
from typing import Any

from modul_3.base import IncidentBase
from modul_3.repository import IncidentRepository


class MalwareIncident(IncidentBase):
    def __init__(
        self,
        incident_id: str,
        asset_id: str,
        description: str,
        malware_family: str,
        file_hash: str,
        priority: str = "medium",
        opened_at: datetime | str | None = None,
        closed_at: datetime | str | None = None,
        status: str = "new",
    ) -> None:
        self._malware_family = ""
        self._file_hash = ""
        super().__init__(
            incident_id=incident_id,
            asset_id=asset_id,
            description=description,
            priority=priority,
            opened_at=opened_at,
            closed_at=closed_at,
            status=status,
        )
        self.malware_family = malware_family
        self.file_hash = file_hash

    @property
    def malware_family(self) -> str:
        return self._malware_family

    @malware_family.setter
    def malware_family(self, value: str) -> None:
        self._malware_family = self._validate_non_empty_str(value, "malware_family")

    @property
    def file_hash(self) -> str:
        return self._file_hash

    @file_hash.setter
    def file_hash(self, value: str) -> None:
        if not isinstance(value, str):
            raise TypeError("file_hash metin (str) tipinde olmalidir.")
        cleaned = value.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{64}", cleaned):
            raise ValueError("file_hash gecerli bir MD5 (32) veya SHA-256 (64) hex degeri olmalidir.")
        self._file_hash = cleaned

    def calculate_priority(self, asset_criticality: str = "medium") -> str:
        if not isinstance(asset_criticality, str):
            raise TypeError("asset_criticality metin (str) tipinde olmalidir.")
        crit = asset_criticality.strip().lower()
        if crit not in self.CRITICALITY_MULTIPLIERS:
            raise ValueError(f"Gecersiz varlik kritikligi: {asset_criticality}")

        score = self.PRIORITY_WEIGHTS[self._priority] * self.CRITICALITY_MULTIPLIERS[crit]
        if score >= 4.0:
            computed = "critical"
        elif score >= 2.6:
            computed = "high"
        elif score >= 1.5:
            computed = "medium"
        else:
            computed = "low"
        self.priority = computed
        return self._priority

    def classify_threat_vector(self) -> dict[str, Any]:
        return {
            "vector": "malware",
            "family": self._malware_family,
            "file_hash": self._file_hash,
            "recommended_action": "isolate_host_and_quarantine_binary",
            "priority": self._priority,
        }

    def to_dict(self) -> dict[str, Any]:
        data = super().to_dict()
        data.update(
            {
                "malware_family": self._malware_family,
                "file_hash": self._file_hash,
            }
        )
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "MalwareIncident":
        if not isinstance(data, dict):
            raise TypeError("data bir sozluk (dict) olmalidir.")
        return cls(
            incident_id=data["incident_id"],
            asset_id=data["asset_id"],
            description=data["description"],
            malware_family=data["malware_family"],
            file_hash=data["file_hash"],
            priority=data.get("priority", "medium"),
            opened_at=data.get("opened_at"),
            closed_at=data.get("closed_at"),
            status=data.get("status", "new"),
        )


class PhishingIncident(IncidentBase):
    _EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

    def __init__(
        self,
        incident_id: str,
        asset_id: str,
        description: str,
        sender_email: str,
        target_url: str | None = None,
        priority: str = "medium",
        opened_at: datetime | str | None = None,
        closed_at: datetime | str | None = None,
        status: str = "new",
    ) -> None:
        self._sender_email = ""
        self._target_url: str | None = None
        super().__init__(
            incident_id=incident_id,
            asset_id=asset_id,
            description=description,
            priority=priority,
            opened_at=opened_at,
            closed_at=closed_at,
            status=status,
        )
        self.sender_email = sender_email
        if target_url is not None:
            self.target_url = target_url

    @property
    def sender_email(self) -> str:
        return self._sender_email

    @sender_email.setter
    def sender_email(self, value: str) -> None:
        if not isinstance(value, str):
            raise TypeError("sender_email metin (str) tipinde olmalidir.")
        cleaned = value.strip().lower()
        if not self._EMAIL_RE.match(cleaned):
            raise ValueError(f"Gecersiz e-posta adresi: {value}")
        self._sender_email = cleaned

    @property
    def target_url(self) -> str | None:
        return self._target_url

    @target_url.setter
    def target_url(self, value: str | None) -> None:
        if value is None:
            self._target_url = None
            return
        if not isinstance(value, str):
            raise TypeError("target_url metin (str) veya None olmalidir.")
        cleaned = value.strip()
        if not cleaned or not (cleaned.startswith("http://") or cleaned.startswith("https://")):
            raise ValueError("target_url http:// veya https:// ile baslamalidir.")
        self._target_url = cleaned

    def calculate_priority(self, asset_criticality: str = "medium") -> str:
        if not isinstance(asset_criticality, str):
            raise TypeError("asset_criticality metin (str) tipinde olmalidir.")
        crit = asset_criticality.strip().lower()
        if crit not in self.CRITICALITY_MULTIPLIERS:
            raise ValueError(f"Gecersiz varlik kritikligi: {asset_criticality}")

        bonus = 0.5 if self._target_url else 0.0
        score = (self.PRIORITY_WEIGHTS[self._priority] + bonus) * self.CRITICALITY_MULTIPLIERS[crit]
        if score >= 4.5:
            computed = "critical"
        elif score >= 3.0:
            computed = "high"
        elif score >= 1.6:
            computed = "medium"
        else:
            computed = "low"
        self.priority = computed
        return self._priority

    def classify_threat_vector(self) -> dict[str, Any]:
        return {
            "vector": "phishing",
            "sender_email": self._sender_email,
            "target_url": self._target_url,
            "recommended_action": "block_sender_and_reset_credentials",
            "priority": self._priority,
        }

    def to_dict(self) -> dict[str, Any]:
        data = super().to_dict()
        data.update(
            {
                "sender_email": self._sender_email,
                "target_url": self._target_url,
            }
        )
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PhishingIncident":
        if not isinstance(data, dict):
            raise TypeError("data bir sozluk (dict) olmalidir.")
        return cls(
            incident_id=data["incident_id"],
            asset_id=data["asset_id"],
            description=data["description"],
            sender_email=data["sender_email"],
            target_url=data.get("target_url"),
            priority=data.get("priority", "medium"),
            opened_at=data.get("opened_at"),
            closed_at=data.get("closed_at"),
            status=data.get("status", "new"),
        )


class UnauthorizedAccessIncident(IncidentBase):
    def __init__(
        self,
        incident_id: str,
        asset_id: str,
        description: str,
        source_ip: str,
        failed_attempts: int = 1,
        priority: str = "medium",
        opened_at: datetime | str | None = None,
        closed_at: datetime | str | None = None,
        status: str = "new",
    ) -> None:
        self._source_ip = ""
        self._failed_attempts = 1
        super().__init__(
            incident_id=incident_id,
            asset_id=asset_id,
            description=description,
            priority=priority,
            opened_at=opened_at,
            closed_at=closed_at,
            status=status,
        )
        self.source_ip = source_ip
        self.failed_attempts = failed_attempts

    @property
    def source_ip(self) -> str:
        return self._source_ip

    @source_ip.setter
    def source_ip(self, value: str) -> None:
        if not isinstance(value, str):
            raise TypeError("source_ip metin (str) tipinde olmalidir.")
        cleaned = value.strip()
        try:
            ipaddress.ip_address(cleaned)
        except ValueError as exc:
            raise ValueError(f"Gecersiz IP adresi: {value}") from exc
        self._source_ip = cleaned

    @property
    def failed_attempts(self) -> int:
        return self._failed_attempts

    @failed_attempts.setter
    def failed_attempts(self, value: int) -> None:
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError("failed_attempts tam sayi (int) olmalidir.")
        if value < 1:
            raise ValueError("failed_attempts en az 1 olmalidir.")
        self._failed_attempts = value

    def calculate_priority(self, asset_criticality: str = "medium") -> str:
        if not isinstance(asset_criticality, str):
            raise TypeError("asset_criticality metin (str) tipinde olmalidir.")
        crit = asset_criticality.strip().lower()
        if crit not in self.CRITICALITY_MULTIPLIERS:
            raise ValueError(f"Gecersiz varlik kritikligi: {asset_criticality}")

        attempt_bonus = 1.0 if self._failed_attempts >= 5 else (0.5 if self._failed_attempts >= 3 else 0.0)
        score = (self.PRIORITY_WEIGHTS[self._priority] + attempt_bonus) * self.CRITICALITY_MULTIPLIERS[crit]
        if score >= 4.0:
            computed = "critical"
        elif score >= 2.8:
            computed = "high"
        elif score >= 1.5:
            computed = "medium"
        else:
            computed = "low"
        self.priority = computed
        return self._priority

    def classify_threat_vector(self) -> dict[str, Any]:
        return {
            "vector": "unauthorized_access",
            "source_ip": self._source_ip,
            "failed_attempts": self._failed_attempts,
            "recommended_action": "block_source_ip_and_revoke_sessions",
            "priority": self._priority,
        }

    def to_dict(self) -> dict[str, Any]:
        data = super().to_dict()
        data.update(
            {
                "source_ip": self._source_ip,
                "failed_attempts": self._failed_attempts,
            }
        )
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "UnauthorizedAccessIncident":
        if not isinstance(data, dict):
            raise TypeError("data bir sozluk (dict) olmalidir.")
        return cls(
            incident_id=data["incident_id"],
            asset_id=data["asset_id"],
            description=data["description"],
            source_ip=data["source_ip"],
            failed_attempts=data.get("failed_attempts", 1),
            priority=data.get("priority", "medium"),
            opened_at=data.get("opened_at"),
            closed_at=data.get("closed_at"),
            status=data.get("status", "new"),
        )


class IncidentManagementService:
    def __init__(self, repository: IncidentRepository) -> None:
        if not isinstance(repository, IncidentRepository):
            raise TypeError("repository bir IncidentRepository nesnesi olmalidir.")
        self._repository = repository

    @property
    def repository(self) -> IncidentRepository:
        return self._repository

    def register_incident(self, incident: IncidentBase) -> IncidentBase:
        return self._repository.add(incident)

    def change_status(
        self,
        incident_id: str,
        new_status: str,
        closed_at: datetime | str | None = None,
    ) -> IncidentBase:
        incident = self._repository.get(incident_id)
        if closed_at is not None:
            incident.closed_at = closed_at
        incident.status = new_status
        return incident

    def get_open_incidents(self) -> list[IncidentBase]:
        return [item for item in self._repository.list_all() if item.is_open()]

    def count_by_type(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for item in self._repository.list_all():
            cls_name = item.__class__.__name__
            counts[cls_name] = counts.get(cls_name, 0) + 1
        return counts

    def average_resolution_hours(self) -> float:
        closed_items = [item for item in self._repository.list_all() if not item.is_open()]
        if not closed_items:
            return 0.0
        total = sum(item.elapsed_hours() for item in closed_items)
        return round(total / len(closed_items), 2)

    def incidents_by_priority(self, priority: str) -> list[IncidentBase]:
        if not isinstance(priority, str):
            raise TypeError("priority metin (str) tipinde olmalidir.")
        target = priority.strip().lower()
        if target not in IncidentBase.PRIORITY_WEIGHTS:
            raise ValueError(f"Gecersiz oncelik seviyesi: {priority}")
        return [item for item in self._repository.list_all() if item.priority == target]
