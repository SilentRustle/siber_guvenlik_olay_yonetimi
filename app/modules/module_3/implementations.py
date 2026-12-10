from datetime import datetime, timedelta, timezone

from .base import (
    IncidentBase,
    InvalidIncidentDataError,
)
from .repository import IncidentRepository


# Zararlı yazılım tespitine dayalı güvenlik olaylarını temsil eden alt sınıftır.
class MalwareIncident(IncidentBase):
    ALLOWED_HASH_LENGTHS: tuple[int, ...] = (32, 40, 64)
    HEX_CHARS: str = "0123456789abcdefABCDEF"

    # Zararlı yazılım ailesi ve dosya özeti (hash) doğrulamasıyla olayı başlatır.
    def __init__(
        self,
        incident_id: str,
        asset_id: str,
        description: str,
        malware_family: str,
        file_hash: str,
        priority: str = "high",
        status: str = "new",
        opened_at: datetime | None = None,
    ) -> None:
        super().__init__(
            incident_id=incident_id,
            asset_id=asset_id,
            description=description,
            priority=priority,
            status=status,
            opened_at=opened_at,
        )
        self.malware_family = malware_family
        self.file_hash = file_hash

    # Zararlı yazılım ailesi adını döndürür.
    @property
    def malware_family(self) -> str:
        return self._malware_family

    # Zararlı yazılım ailesi adını boş olmama kuralına göre doğrulayıp küçük harfle atar.
    @malware_family.setter
    def malware_family(self, value: str) -> None:
        cleaned = self._validate_non_empty_str(value, "malware_family")
        self._malware_family = cleaned.lower()

    # Zararlı dosyaya ait doğrulanmış onaltılık hash özetini döndürür
    @property
    def file_hash(self) -> str:
        return self._file_hash

    # Dosya hash değerinin MD5/SHA1/SHA256 uzunluğunda onaltılık dize olduğunu doğrular.
    @file_hash.setter
    def file_hash(self, value: str) -> None:
        cleaned = self._validate_non_empty_str(value, "file_hash").lower()
        if not self.is_valid_hex_hash(cleaned):
            raise InvalidIncidentDataError(
                "file_hash 32, 40 veya 64 karakterli gecerli bir hex ozeti olmalidir."
            )
        self._file_hash = cleaned

    # Verilen metnin geçerli onaltılık (hex) hash formatında olup olmadığını elle kontrol eder.
    @classmethod
    def is_valid_hex_hash(cls, candidate: str) -> bool:
        if not isinstance(candidate, str):
            return False
        stripped = candidate.strip()
        if len(stripped) not in cls.ALLOWED_HASH_LENGTHS:
            return False
        return all(ch in cls.HEX_CHARS for ch in stripped)

   # Varlık kritikliği ile fidye yazılımı ailesi risk puanını birleştirerek olay önceliğini hesaplar.
    def calculate_priority(self, asset_criticality: str = "medium") -> str:
        crit = self._validate_priority(asset_criticality)
        base_weight = self.PRIORITY_WEIGHTS[self._priority]
        crit_mult = self.CRITICALITY_MULTIPLIERS[crit]
        raw_score = base_weight * crit_mult + 2
        if "ransom" in self._malware_family or "lock" in self._malware_family:
            raw_score += 3
        self._priority = self._score_to_priority(raw_score)
        return self._priority

    # Zararlı yazılım tehdit vektörü ve karantina aksiyonunu sözlükolarak döndürür.
    def classify_threat_vector(self) -> dict[str, object]:
        return {
            "vector": "malware",
            "malware_family": self._malware_family,
            "recommended_action": "isolate_host_and_quarantine_binary",
        }

    # Zararlı yazılım olay verilerini sözlüğe dönüştürür.
    def to_dict(self) -> dict[str, object]:
        data = super().to_dict()
        data.update(
            {
                "malware_family": self._malware_family,
                "file_hash": self._file_hash,
            }
        )
        return data


# Oltalama (phishing) saldırılarına dayalı güvenlik olaylarını temsil eder.
class PhishingIncident(IncidentBase):
    ALLOWED_CHANNELS: tuple[str, ...] = ("email", "sms", "messaging", "web")

    # Gönderici adresi, hedef bağlantı ve iletişim kanalı doğrulamasıyla olayı başlatır.
    def __init__(
        self,
        incident_id: str,
        asset_id: str,
        description: str,
        sender_address: str,
        target_url: str | None = None,
        phishing_channel: str = "email",
        priority: str = "medium",
        status: str = "new",
        opened_at: datetime | None = None,
    ) -> None:
        super().__init__(
            incident_id=incident_id,
            asset_id=asset_id,
            description=description,
            priority=priority,
            status=status,
            opened_at=opened_at,
        )
        self.sender_address = sender_address
        self.target_url = target_url
        self.phishing_channel = phishing_channel

    # saldırıyı başlatan kişinin e-posta adresini döndürür.
    @property
    def sender_address(self) -> str:
        return self._sender_address

    # Gönderici adresinin boş olmayan bir metin olduğunu doğrulayıp kaydeder.
    @sender_address.setter
    def sender_address(self, value: str) -> None:
        cleaned = self._validate_non_empty_str(value, "sender_address").lower()
        if not self.is_valid_email(cleaned):
            raise InvalidIncidentDataError(f"Gecersiz gonderici e-posta adresi: {value}")
        self._sender_address = cleaned

    # E-posta adresinin biçimce doğru olduğunu kontrol eder. (kullanici@alan.uzanti)
    @staticmethod
    def is_valid_email(address: str) -> bool:
        if not isinstance(address, str) or " " in address or address.count("@") != 1:
            return False
        local_part, domain_part = address.split("@")
        if not local_part or not domain_part:
            return False
        if "." not in domain_part or domain_part.startswith(".") or domain_part.endswith("."):
            return False
        labels = domain_part.split(".")
        return all(bool(label) for label in labels) and len(labels[-1]) >= 2

    # Oltalama içeriğinde yer alan zararlı hedef bağlantıyı döndürür.
    @property
    def target_url(self) -> str | None:
        return self._target_url

    # Hedef bağlantıyı doğrular; varsa http/https ile başlamasını zorunlu kılar.
    @target_url.setter
    def target_url(self, value: str | None) -> None:
        if value is None:
            self._target_url = None
            return
        cleaned = self._validate_non_empty_str(value, "target_url")
        if not (cleaned.startswith("http://") or cleaned.startswith("https://")):
            raise InvalidIncidentDataError("target_url 'http://' veya 'https://' ile baslamalidir.")
        self._target_url = cleaned

    # Oltalama saldırısının gerçekleştiği iletişim kanalını döndürür.
    @property
    def phishing_channel(self) -> str:
        return self._phishing_channel

    # Oltalama kanalının desteklenen kanallardan biri olduğunu doğrular.
    @phishing_channel.setter
    def phishing_channel(self, value: str) -> None:
        cleaned = self._validate_non_empty_str(value, "phishing_channel").lower()
        if cleaned not in self.ALLOWED_CHANNELS:
            raise InvalidIncidentDataError(f"Gecersiz oltalama kanali: {value}")
        self._phishing_channel = cleaned

    # Gönderici e-posta adresinden alan adını ayıklar.
    @staticmethod
    def extract_domain(email_address: str) -> str:
        cleaned = IncidentBase._validate_non_empty_str(email_address, "email_address").lower()
        if "@" not in cleaned:
            raise InvalidIncidentDataError("Alan adi ayiklamak icin '@' karakteri gereklidir.")
        return cleaned.split("@", 1)[1]

    # Oltalama olayları için bağlantı varlığı ve varlık kritikliğine göre oltalama önceliğini hesaplar.
    def calculate_priority(self, asset_criticality: str = "medium") -> str:
        crit = self._validate_priority(asset_criticality)
        base_weight = self.PRIORITY_WEIGHTS[self._priority]
        crit_mult = self.CRITICALITY_MULTIPLIERS[crit]
        raw_score = base_weight * crit_mult
        if self._target_url is not None:
            raw_score += 2
        self._priority = self._score_to_priority(raw_score)
        return self._priority

    # Oltalama tehdit vektörü ve müdahale aksiyonunu döndürür.
    def classify_threat_vector(self) -> dict[str, object]:
        return {
            "vector": "phishing",
            "channel": self._phishing_channel,
            "recommended_action": "block_sender_and_reset_credentials",
        }

    # Oltalama olay verilerini sözlüğe dönüştürür.
    def to_dict(self) -> dict[str, object]:
        data = super().to_dict()
        data.update(
            {
                "sender_address": self._sender_address,
                "target_url": self._target_url,
                "phishing_channel": self._phishing_channel,
            }
        )
        return data


# Yetkisiz erişim ve kaba kuvvet girişimlerine dayalı güvenlik olaylarını temsil eder.
class UnauthorizedAccessIncident(IncidentBase):
    # Kaynak IP adresi, başarısız deneme sayısı ve hedef hesap doğrulamasıyla olayı başlatır.
    def __init__(
        self,
        incident_id: str,
        asset_id: str,
        description: str,
        source_ip: str,
        failed_attempts: int = 1,
        target_account: str = "unknown",
        priority: str = "high",
        status: str = "new",
        opened_at: datetime | None = None,
    ) -> None:
        super().__init__(
            incident_id=incident_id,
            asset_id=asset_id,
            description=description,
            priority=priority,
            status=status,
            opened_at=opened_at,
        )
        self.source_ip = source_ip
        self.failed_attempts = failed_attempts
        self.target_account = target_account

    # Kaynak IP adresini döndürür.
    @property
    def source_ip(self) -> str:
        return self._source_ip

    # Kaynak IP adresinin geçerli dört oktetli IPv4 adresi olduğunu doğrulayarak atar.
    @source_ip.setter
    def source_ip(self, value: str) -> None:
        cleaned = self._validate_non_empty_str(value, "source_ip")
        if not self.is_valid_ipv4(cleaned):
            raise InvalidIncidentDataError(f"Gecersiz kaynak IP adresi: {value}")
        self._source_ip = cleaned

    # Verilen dizenin baştaki sıfırlar olmadan 0-255 aralığında olduğunu doğrular.
    @staticmethod
    def is_valid_ipv4(ip_str: str) -> bool:
        if not isinstance(ip_str, str):
            return False
        parts = ip_str.split(".")
        if len(parts) != 4:
            return False
        for part in parts:
            if not part.isdigit():
                return False
            if len(part) > 1 and part.startswith("0"):
                return False
            octet = int(part)
            if octet < 0 or octet > 255:
                return False
        return True

    # Başarısız oturum açma deneme sayısını döndürür.
    @property
    def failed_attempts(self) -> int:
        return self._failed_attempts

    # Başarısız deneme sayısının pozitif tamsayı olduğunu doğrular.
    @failed_attempts.setter
    def failed_attempts(self, value: int) -> None:
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise InvalidIncidentDataError("failed_attempts en az 1 olan bir tamsayi olmalidir.")
        self._failed_attempts = value

    # Yetkisiz erişim girişiminde hedeflenen kullanıcı hesabını döndürür.
    @property
    def target_account(self) -> str:
        return self._target_account

    # Hedef kullanıcı hesabını doğrulayarak atar.
    @target_account.setter
    def target_account(self, value: str) -> None:
        self._target_account = self._validate_non_empty_str(value, "target_account")

    # Yetkisiz erişim olayları için deneme sayısı ve ayrıcalıklı hesap riskine göre öncelik hesaplar.
    def calculate_priority(self, asset_criticality: str = "medium") -> str:
        crit = self._validate_priority(asset_criticality)
        base_weight = self.PRIORITY_WEIGHTS[self._priority]
        crit_mult = self.CRITICALITY_MULTIPLIERS[crit]
        raw_score = base_weight * crit_mult
        if self._failed_attempts >= 5:
            raw_score += 2
        if "admin" in self._target_account.lower() or "root" in self._target_account.lower():
            raw_score += 2
        self._priority = self._score_to_priority(raw_score)
        return self._priority

    # Yetkisiz erişim tehdit vektörü ve önerilen engelleme aksiyonunu döndürür.
    def classify_threat_vector(self) -> dict[str, object]:
        return {
            "vector": "unauthorized_access",
            "source_ip": self._source_ip,
            "recommended_action": "block_source_ip_and_revoke_sessions",
        }

    # Yetkisiz erişim olay verilerini sözlüğe dönüştürür.
    def to_dict(self) -> dict[str, object]:
        data = super().to_dict()
        data.update(
            {
                "source_ip": self._source_ip,
                "failed_attempts": self._failed_attempts,
                "target_account": self._target_account,
            }
        )
        return data


# Olay yaşam döngüsü, önceliklendirme ve SOC raporlama iş mantığını yöneten servis sınıfıdır.
class IncidentManagementService:
    # Depo katmanı bağımlılığını doğrulayarak servisi başlatır.
    def __init__(self, repository: IncidentRepository) -> None:
        if not isinstance(repository, IncidentRepository):
            raise InvalidIncidentDataError("repository bir IncidentRepository nesnesi olmalidir.")
        self._repository = repository

    # Bağlı depo nesnesini döndürür.
    @property
    def repository(self) -> IncidentRepository:
        return self._repository

    # Yeni bir olayı varlık kritikliğine göre önceliklendirerek depoya kaydeder.
    def create_incident(
        self,
        incident: IncidentBase,
        asset_criticality: str | None = None,
    ) -> IncidentBase:
        if not isinstance(incident, IncidentBase):
            raise InvalidIncidentDataError("incident bir IncidentBase nesnesi olmalidir.")
        if asset_criticality is not None:
            incident.calculate_priority(asset_criticality)
        return self._repository.add(incident)

    # Mevcut bir olayın yaşam döngüsü ve varsa kapanış zamanını günceller.
    def update_status(
        self,
        incident_id: str,
        new_status: str,
        closed_at: datetime | None = None,
    ) -> IncidentBase:
        incident = self._repository.get(incident_id)
        incident.change_status(new_status, closed_at=closed_at)
        return incident

    # Belirtilen olayın önceliğini varlık kritikliğine göre yeniden hesaplar.
    def calculate_incident_priority(
        self,
        incident_id: str,
        asset_criticality: str = "medium",
    ) -> str:
        incident = self._repository.get(incident_id)
        return incident.calculate_priority(asset_criticality)

    # Henüz kapatılmamış tüm açık olayları döndürür.
    def list_open_incidents(self) -> list[IncidentBase]:
        return [item for item in self._repository.list_all() if item.is_open()]

    # Olay türlerine göre adet dağılımını döndürür.
    def get_statistics_by_type(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for item in self._repository.list_all():
            type_name = item.__class__.__name__
            counts[type_name] = counts.get(type_name, 0) + 1
        return counts

    # Kapatılmış olayların ortalama çözüm süresini saat cinsinden hesaplar.
    def calculate_average_resolution_hours(self) -> float:
        closed_items = self._repository.filter_by_status("closed")
        if not closed_items:
            return 0.0
        total_hours = sum(item.elapsed_hours() for item in closed_items)
        return round(total_hours / len(closed_items), 2)

    # Son N gün içinde açılmış güvenlik olaylarını listeler.
    def get_recent_incidents(
        self,
        days: int = 7,
        reference_time: datetime | None = None,
    ) -> list[IncidentBase]:
        if isinstance(days, bool) or not isinstance(days, int) or days < 0:
            raise InvalidIncidentDataError("days sifir veya pozitif bir tamsayi olmalidir.")
        ref = (
            IncidentBase._normalize_datetime(reference_time)
            if reference_time is not None
            else datetime.now(timezone.utc)
        )
        threshold = ref - timedelta(days=days)
        return [item for item in self._repository.list_all() if item.opened_at >= threshold]
