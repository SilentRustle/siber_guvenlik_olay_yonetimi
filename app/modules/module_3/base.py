from abc import ABC, abstractmethod
from datetime import datetime, timezone


# Güvenlik olay modülü için temel özel istisna sınıfıdır.
class IncidentError(Exception):
    pass


# Geçersiz tip veya hatalı alan verisi girildiğinde fırlatılır.
class InvalidIncidentDataError(IncidentError, TypeError, ValueError):
    pass


# Kurallara aykırı durum geçişi istendiğinde fırlatılır.
class InvalidStateTransitionError(IncidentError, ValueError):
    pass


# İstenen kimliğe sahip olay bulunamadığında fırlatılır.
class IncidentNotFoundError(IncidentError, LookupError):
    pass


# Tüm güvenlik olayı alt sınıflarının miras aldığı soyut temel sınıftır.
class IncidentBase(ABC):
    VALID_STATUSES: tuple[str, ...] = ("new", "investigating", "contained", "closed")
    ALLOWED_TRANSITIONS: dict[str, tuple[str, ...]] = {
        "new": ("investigating", "contained"),
        "investigating": ("contained", "closed"),
        "contained": ("investigating", "closed"),
        "closed": (),
    }
    PRIORITY_WEIGHTS: dict[str, int] = {
        "low": 1,
        "medium": 2,
        "high": 3,
        "critical": 4,
    }
    CRITICALITY_MULTIPLIERS: dict[str, int] = {
        "low": 1,
        "medium": 2,
        "high": 3,
        "critical": 4,
    }

    # Temel olay özniteliklerini doğrular ve başlatır.
    def __init__(
        self,
        incident_id: str,
        asset_id: str,
        description: str,
        priority: str = "medium",
        status: str = "new",
        opened_at: datetime | None = None,
    ) -> None:
        self.incident_id = incident_id
        self.asset_id = asset_id
        self.description = description
        self._priority = self._validate_priority(priority)
        self._status = self._validate_initial_status(status)
        self._opened_at = self._normalize_datetime(opened_at) if opened_at is not None else datetime.now(timezone.utc)
        self._closed_at: datetime | None = self._opened_at if self._status == "closed" else None

    # Metin alanlarının boş olmamasını ve doğru tipte olmasını kontrol eder.
    @staticmethod
    def _validate_non_empty_str(value: str, field_name: str) -> str:
        if not isinstance(value, str):
            raise InvalidIncidentDataError(f"{field_name} metin (str) tipinde olmalidir.")
        cleaned = value.strip()
        if not cleaned:
            raise InvalidIncidentDataError(f"{field_name} bos veya yalnizca bosluk olamaz.")
        return cleaned

    # Öncelik değerinin geçerli seviyelerden ["low", "medium", "high", "critical"] biri olduğunu doğrular.
    @classmethod
    def _validate_priority(cls, priority: str) -> str:
        if not isinstance(priority, str):
            raise InvalidIncidentDataError("priority metin (str) tipinde olmalidir.")
        cleaned = priority.strip().lower()
        if cleaned not in cls.PRIORITY_WEIGHTS:
            raise InvalidIncidentDataError(f"Gecersiz oncelik seviyesi: {priority}")
        return cleaned

    # Başlangıç durum değerinin izin verilen durumlardan biri ["new","investigating","contained","closed" ] olduğunu doğrular.
    @classmethod
    def _validate_initial_status(cls, status: str) -> str:
        if not isinstance(status, str):
            raise InvalidIncidentDataError("status metin (str) tipinde olmalidir.")
        cleaned = status.strip().lower()
        if cleaned not in cls.VALID_STATUSES:
            raise InvalidIncidentDataError(f"Gecersiz olay durumu: {status}")
        return cleaned

    # Tarih-saat bilgisini UTC saat dilimiyle standartlaştırır.
    @staticmethod
    def _normalize_datetime(dt_value: datetime) -> datetime:
        if not isinstance(dt_value, datetime):
            raise InvalidIncidentDataError("Tarih bilgisi datetime nesnesi olmalidir.")
        if dt_value.tzinfo is None:
            return dt_value.replace(tzinfo=timezone.utc)
        return dt_value.astimezone(timezone.utc)

    # Olay kimliğini döndürür.
    @property
    def incident_id(self) -> str:
        return self._incident_id

    # Dışarıdan gelen olay kimliği değerini boş olmama kuralına göre doğrulayarak atar.
    @incident_id.setter
    def incident_id(self, value: str) -> None:
        self._incident_id = self._validate_non_empty_str(value, "incident_id")

    # Güvenlik olayından etkilenen sistem veya varlığın kimlik bilgisini döndürür
    @property
    def asset_id(self) -> str:
        return self._asset_id

    # Etkilenen varlık kimliğini metin ve boş olmama kurallarından geçirerek nesneye atar.
    @asset_id.setter
    def asset_id(self, value: str) -> None:
        self._asset_id = self._validate_non_empty_str(value, "asset_id")

    # Olay açıklamasını döndürür.
    @property
    def description(self) -> str:
        return self._description

    # Olay açıklamasını doğrulayarak atar.
    @description.setter
    def description(self, value: str) -> None:
        self._description = self._validate_non_empty_str(value, "description")

    # Olay öncelik seviyesini döndürür.
    @property
    def priority(self) -> str:
        return self._priority

    # Olay öncelik seviyesini doğrulayarak günceller.
    @priority.setter
    def priority(self, value: str) -> None:
        self._priority = self._validate_priority(value)

    # Mevcut olay durumunu döndürür.
    @property
    def status(self) -> str:
        return self._status

    # Durum geçiş kurallarına göre olay durumunu günceller.
    @status.setter
    def status(self, new_status: str) -> None:
        self.change_status(new_status)

    # Olayın açılış zamanını döndürür.
    @property
    def opened_at(self) -> datetime:
        return self._opened_at

    # Olayın kapanış zamanını döndürür.
    @property
    def closed_at(self) -> datetime | None:
        return self._closed_at

    # Olayın halen açık olup olmadığını kontrol eder.
    def is_open(self) -> bool:
        return self._status != "closed"

    # Durum geçiş matrisini kontrol ederek olay durumunu ilerletir.
    def change_status(self, new_status: str, closed_at: datetime | None = None) -> str:
        if not isinstance(new_status, str):
            raise InvalidIncidentDataError("Yeni durum metin (str) tipinde olmalidir.")
        target = new_status.strip().lower()
        if target not in self.VALID_STATUSES:
            raise InvalidIncidentDataError(f"Tanimsiz olay durumu: {new_status}")
        if self._status == "closed":
            raise InvalidStateTransitionError("Kapatilmis (closed) bir olayin durumu degistirilemez.")
        if target not in self.ALLOWED_TRANSITIONS[self._status]:
            raise InvalidStateTransitionError(
                f"Gecersiz durum gecisi: '{self._status}' -> '{target}'"
            )

        self._status = target
        if target == "closed":
            resolved_time = self._normalize_datetime(closed_at) if closed_at is not None else datetime.now(timezone.utc)
            if resolved_time < self._opened_at:
                raise InvalidIncidentDataError("Kapanis zamani acilis zamanindan once olamaz.")
            self._closed_at = resolved_time
        return self._status

    # Olayın açılışından kapanışına kadar geçen süreyi saat cinsinden hesaplar.
    def elapsed_hours(self, reference_time: datetime | None = None) -> float:
        if self._closed_at is not None:
            end_dt = self._closed_at
        elif reference_time is not None:
            end_dt = self._normalize_datetime(reference_time)
        else:
            end_dt = datetime.now(timezone.utc)

        diff = (end_dt - self._opened_at).total_seconds()
        return round(max(diff, 0.0) / 3600.0, 2)

    # Sayısal risk puanını standart öncelik etiketine dönüştürür.
    @staticmethod
    def _score_to_priority(score: int) -> str:
        if score >= 12:
            return "critical"
        if score >= 7:
            return "high"
        if score >= 4:
            return "medium"
        return "low"

    # Varlık kritikliğine göre olay önceliğini alt sınıfa özgü hesaplar.
    @abstractmethod
    def calculate_priority(self, asset_criticality: str = "medium") -> str:
        pass

    # Alt sınıfa özgü tehdit vektörü ve önerilen müdahale aksiyonunu döndürür.
    @abstractmethod
    def classify_threat_vector(self) -> dict[str, object]:
        pass

    # Temel olay verilerini sözlük yapısına dönüştürür.
    def to_dict(self) -> dict[str, object]:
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

    # Okunabilir olay özeti döndürür.
    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__}(id={self._incident_id!r}, "
            f"asset={self._asset_id!r}, priority={self._priority!r}, status={self._status!r})"
        )
