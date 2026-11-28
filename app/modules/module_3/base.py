from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Any


class IncidentBase(ABC):
    VALID_STATUSES: tuple[str, ...] = ("new", "investigating", "contained", "closed")
    ALLOWED_TRANSITIONS: dict[str, tuple[str, ...]] = {
        "new": ("new", "investigating", "contained", "closed"),
        "investigating": ("investigating", "contained", "closed"),
        "contained": ("contained", "closed"),
        "closed": ("closed",),
    }
    PRIORITY_WEIGHTS: dict[str, float] = {
        "low": 1.0,
        "medium": 2.0,
        "high": 3.0,
        "critical": 4.0,
    }
    CRITICALITY_MULTIPLIERS: dict[str, float] = {
        "low": 0.8,
        "medium": 1.0,
        "high": 1.3,
        "critical": 1.6,
    }

    def __init__(
        self,
        incident_id: str,
        asset_id: str,
        description: str,
        priority: str = "medium",
        opened_at: datetime | str | None = None,
        closed_at: datetime | str | None = None,
        status: str = "new",
    ) -> None:
        self._incident_id = ""
        self._asset_id = ""
        self._description = ""
        self._priority = "medium"
        self._status = "new"
        self._opened_at = datetime.now(timezone.utc)
        self._closed_at: datetime | None = None

        self.incident_id = incident_id
        self.asset_id = asset_id
        self.description = description
        self.priority = priority
        self.opened_at = opened_at

        if closed_at is not None:
            self.closed_at = closed_at

        self.status = status

    @staticmethod
    def _validate_non_empty_str(value: Any, field_name: str) -> str:
        if not isinstance(value, str):
            raise TypeError(f"{field_name} metin (str) tipinde olmalidir.")
        cleaned = value.strip()
        if not cleaned:
            raise ValueError(f"{field_name} bos olamaz.")
        return cleaned

    @staticmethod
    def parse_timestamp(value: datetime | str | None) -> datetime:
        if value is None:
            return datetime.now(timezone.utc)
        if isinstance(value, datetime):
            dt = value
        elif isinstance(value, str):
            text = value.strip()
            if not text:
                raise ValueError("Tarih metni bos olamaz.")
            if text.endswith("Z"):
                text = text[:-1] + "+00:00"
            try:
                dt = datetime.fromisoformat(text)
            except ValueError as exc:
                raise ValueError(f"Gecersiz tarih formati: {value}") from exc
        else:
            raise TypeError("Zaman damgasi datetime, str veya None olmalidir.")

        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    @property
    def incident_id(self) -> str:
        return self._incident_id

    @incident_id.setter
    def incident_id(self, value: str) -> None:
        self._incident_id = self._validate_non_empty_str(value, "incident_id")

    @property
    def asset_id(self) -> str:
        return self._asset_id

    @asset_id.setter
    def asset_id(self, value: str) -> None:
        self._asset_id = self._validate_non_empty_str(value, "asset_id")

    @property
    def description(self) -> str:
        return self._description

    @description.setter
    def description(self, value: str) -> None:
        self._description = self._validate_non_empty_str(value, "description")

    @property
    def priority(self) -> str:
        return self._priority

    @priority.setter
    def priority(self, value: str) -> None:
        if not isinstance(value, str):
            raise TypeError("priority metin (str) tipinde olmalidir.")
        cleaned = value.strip().lower()
        if cleaned not in self.PRIORITY_WEIGHTS:
            raise ValueError(f"Gecersiz oncelik seviyesi: {value}")
        self._priority = cleaned

    @property
    def status(self) -> str:
        return self._status

    @status.setter
    def status(self, value: str) -> None:
        if not isinstance(value, str):
            raise TypeError("status metin (str) tipinde olmalidir.")
        cleaned = value.strip().lower()
        if cleaned not in self.VALID_STATUSES:
            raise ValueError(f"Gecersiz olay durumu: {value}")

        allowed = self.ALLOWED_TRANSITIONS.get(self._status, ())
        if cleaned not in allowed:
            if self._status == "closed" and cleaned != "closed":
                raise ValueError("Kapatilmis olayin durumu degistirilemez.")
            raise ValueError(
                f"Durum gecisine izin verilmiyor: {self._status} -> {cleaned}"
            )

        self._status = cleaned
        if self._status == "closed" and self._closed_at is None:
            self._closed_at = datetime.now(timezone.utc)

    @property
    def opened_at(self) -> datetime:
        return self._opened_at

    @opened_at.setter
    def opened_at(self, value: datetime | str | None) -> None:
        parsed = self.parse_timestamp(value)
        if self._closed_at is not None and parsed > self._closed_at:
            raise ValueError("opened_at zamani closed_at zamanindan sonra olamaz.")
        self._opened_at = parsed

    @property
    def closed_at(self) -> datetime | None:
        return self._closed_at

    @closed_at.setter
    def closed_at(self, value: datetime | str | None) -> None:
        if value is None:
            self._closed_at = None
            return
        parsed = self.parse_timestamp(value)
        if parsed < self._opened_at:
            raise ValueError("closed_at zamani opened_at zamanindan once olamaz.")
        self._closed_at = parsed

    def is_open(self) -> bool:
        return self._status != "closed"

    def elapsed_hours(self, end_time: datetime | str | None = None) -> float:
        if self._closed_at is not None:
            finish = self._closed_at
        elif end_time is not None:
            finish = self.parse_timestamp(end_time)
        else:
            finish = datetime.now(timezone.utc)

        if finish < self._opened_at:
            raise ValueError("Bitis zamani acilis zamanindan once olamaz.")
        diff = finish - self._opened_at
        return round(diff.total_seconds() / 3600.0, 2)

    @abstractmethod
    def calculate_priority(self, asset_criticality: str = "medium") -> str:
        """Olay turune ve varlik kritikligine gore oncelik hesaplar."""

    @abstractmethod
    def classify_threat_vector(self) -> dict[str, Any]:
        """Tehdit vektorunu siniflandirir ve onerilen aksiyonu dondurur."""

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.__class__.__name__,
            "incident_id": self._incident_id,
            "asset_id": self._asset_id,
            "description": self._description,
            "priority": self._priority,
            "status": self._status,
            "opened_at": self._opened_at.isoformat(),
            "closed_at": self._closed_at.isoformat() if self._closed_at is not None else None,
        }

    @classmethod
    @abstractmethod
    def from_dict(cls, data: dict[str, Any]) -> "IncidentBase":
        """Sozluk verisinden olay nesnesi olusturur."""
