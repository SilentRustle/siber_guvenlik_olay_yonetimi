from datetime import date

from .base import VulnerabilityBase
from .repository import VulnerabilityRepository

## ------------------------- Sub Classes -------------------------##

# Eski veya yamalanmamış yazılım sürümünden kaynaklanan zafiyeti temsil eder
class SoftwareVulnerability(VulnerabilityBase):
    # Ortak alanlara ek olarak yazılım adı ve sürümünü alır
    def __init__(self, *, software_name: str, software_version: str, vuln_id: str, asset_id: str,
            title: str, severity_score: float, due_date: date | str, status: str = "open") -> None:
        super().__init__(vuln_id, asset_id, title, severity_score, due_date, status)
        self._software_name = self._require_text(software_name, "software_name")
        self.software_version = software_version


    # Etkilenen yazılımın adını döndürür
    @property
    def software_name(self) -> str:
        return self._software_name


    # Etkilenen yazılımın sürümünü döndürür
    @property
    def software_version(self) -> str:
        return self._software_version


    # Sürüm bilgisini boş olmayacak şekilde günceller
    @software_version.setter
    def software_version(self, value: str) -> None:
        self._software_version = self._require_text(value, "software_version")


    # Yazılımın güncel sürüme yükseltilmesini önerir
    def fix_advice(self) -> str:
        return (f"Upgrade {self.software_name} {self.software_version} "
                f"to the latest version released by the developer.")


    # Güncelleme test gerektirdiği için 30 gün süre tanır
    def default_fix_days(self) -> int:
        return 30


    # Ortak özete yazılım adı ve sürümünü ekler
    def __str__(self) -> str:
        return f"{super().__str__()} | software: {self.software_name} {self.software_version}"


# Hatalı veya güvensiz bir sistem ayarından kaynaklanan zafiyeti temsil eder
class ConfigurationVulnerability(VulnerabilityBase):
    # Ortak alanlara ek olarak hatalı ayar bilgisini alır
    def __init__(self, *, misconfiguration: str, vuln_id: str, asset_id: str, title: str,
            severity_score: float, due_date: date | str, status: str = "open") -> None:
        super().__init__(vuln_id, asset_id, title, severity_score, due_date, status)
        self._misconfiguration = self._require_text(misconfiguration, "misconfiguration")


    # Hatalı ayarı döndürür
    @property
    def misconfiguration(self) -> str:
        return self._misconfiguration


    # Hatalı ayarın güvenli yapılandırmaya göre düzeltilmesini önerir
    def fix_advice(self) -> str:
        return (f"Correct the '{self.misconfiguration}' setting "
                f"according to the secure configuration guidelines.")


    # Ayar değişikliği için 14 gün süre tanır
    def default_fix_days(self) -> int:
        return 14


    # Ortak özete hatalı ayarı ekler
    def __str__(self) -> str:
        return f"{super().__str__()} | misconfiguration: {self.misconfiguration}"


# Bir hesabın zayıf şifre kullanmasından kaynaklanan zafiyeti temsil eder
class WeakPasswordVulnerability(VulnerabilityBase):
    _PRIVILEGED_ACCOUNTS = ("admin", "root", "administrator")

    # Ortak alanlara ek olarak hesap adını alır
    def __init__(self, *, account_name: str, vuln_id: str, asset_id: str, title: str,
            severity_score: float, due_date: date | str, status: str = "open") -> None:
        super().__init__(vuln_id, asset_id, title, severity_score, due_date, status)
        self._account_name = self._require_text(account_name, "account_name")


    # Zayıf şifreli hesabın adını döndürür
    @property
    def account_name(self) -> str:
        return self._account_name


    # Hesabın yönetici yetkili bir hesap olup olmadığını döndürür
    def is_privileged(self) -> bool:
        return self.account_name.lower() in self._PRIVILEGED_ACCOUNTS


    # Hesap şifresinin güçlü bir şifreyle değiştirilmesini önerir
    def fix_advice(self) -> str:
        return (f"Change the password of the '{self.account_name}' account "
                f"to a strong password of at least 12 characters.")


    # Yetkili hesaplar için 1 gün, diğerleri için 7 gün süre tanır
    def default_fix_days(self) -> int:
        return 1 if self.is_privileged() else 7


    # Ortak özete hesap adını ekler
    def __str__(self) -> str:
        return f"{super().__str__()} | account: {self.account_name}"

## ------------------------- Service Classes ------------------------- ##

# Zafiyet kayıtları üzerindeki iş kurallarını ve sorguları yöneten servis
class VulnerabilityService:
    _asset_service: object | None = None

    # Kayıt sırasında varlık kontrolü için kullanılacak servisi ayarlar
    @classmethod
    def set_asset_service(cls, asset_service: object | None) -> None:
        if asset_service is not None and not callable(getattr(asset_service, "get_asset", None)):
            raise TypeError("asset_service must provide a get_asset(asset_id) method.")
        cls._asset_service = asset_service


    # Zafiyeti kayıt kurallarından geçirip depoya ekler
    @classmethod
    def register_vulnerability(cls, vulnerability: VulnerabilityBase) -> None:
        if cls._asset_service is None:
            raise ValueError(
                "Asset service is not set. "
                "Call VulnerabilityService.set_asset_service() first."
            )

        if cls._asset_service.get_asset(vulnerability.asset_id) is None:
            raise ValueError("Given asset_id doesn't match inside of AssetRepository")

        VulnerabilityRepository.add(vulnerability)


    # ID'si verilen zafiyeti depodan siler
    @staticmethod
    def remove_vulnerability(vuln_id: str) -> None:
        VulnerabilityRepository.remove(vuln_id)


    # ID ile zafiyeti bulur, yoksa None döndürür
    @staticmethod
    def find_vulnerability(vuln_id: str) -> VulnerabilityBase | None:
        return VulnerabilityRepository.find(vuln_id)


    # Kayıtlı zafiyetin başlığını değiştirir
    @classmethod
    def change_title(cls, vuln_id: str, title: str) -> None:
        cls._get_vulnerability(vuln_id).title = title


    # Kayıtlı zafiyetin önem puanını değiştirir
    @classmethod
    def change_severity_score(cls, vuln_id: str, severity_score: float | int) -> None:
        cls._get_vulnerability(vuln_id).severity_score = severity_score


    # Kayıtlı zafiyetin durumunu geçiş kurallarına göre değiştirir
    @classmethod
    def change_status(cls, vuln_id: str, status: str) -> None:
        cls._get_vulnerability(vuln_id).status = status


    # Verilen puanı doğrulayıp karşılık gelen önem derecesini belirler
    @staticmethod
    def determine_severity_level(score: float) -> str:
        VulnerabilityBase.validate_severity_score(score)
        return VulnerabilityBase.severity_level_from_score(score)


    # Bir varlığın zafiyetlerini önem puanına göre sıralı listeler
    @classmethod
    def list_by_asset(cls, asset_id: str, descending: bool = True,
            only_open: bool = False) -> list[VulnerabilityBase]:
        vulnerabilities = VulnerabilityRepository.filter_by_asset(asset_id)

        if only_open:
            vulnerabilities = [v for v in vulnerabilities if cls._is_status_open(v.status)]

        return sorted(vulnerabilities, key=lambda v: v.severity_score, reverse=descending)


    # Son tarihi geçmiş ve kapatılmamış zafiyetleri tarihe göre listeler
    @classmethod
    def list_expired_vulnerabilities(cls, descending: bool = False) -> list[VulnerabilityBase]:
        vulnerabilities = [v for v in VulnerabilityRepository.get_all() 
                           if cls._is_status_open(v.status)]

        expired_vulnerabilities = [v for v in vulnerabilities if date.today() > v.due_date]

        return sorted(expired_vulnerabilities, key=lambda v: v.due_date, reverse=descending)


    # Bir varlıktaki açık zafiyetlerin ortalama puanını hesaplar
    @classmethod
    def calculate_average_severity_score_of(cls, asset_id: str) -> float:
        vulnerabilities = VulnerabilityRepository.filter_by_asset(asset_id)

        list_of_scores = [s.severity_score for s in vulnerabilities
                          if cls._is_status_open(s.status)]

        return round(sum(list_of_scores) / len(list_of_scores), 1) if list_of_scores else 0.0


    # Varlıkları açık zafiyetlerinin ortalama puanına göre büyükten küçüğe sıralar
    @classmethod
    def prioritize(cls) -> list[tuple[str, float]]:
        priority_list_unordered = [(a, cls.calculate_average_severity_score_of(a))
                                   for a in VulnerabilityRepository.get_all_asset_ids()]

        return sorted(priority_list_unordered, key=lambda score: score[1], reverse=True)


    # Tüm zafiyetlerin durum, derece ve gecikme özetini üretir
    @classmethod
    def summary_report(cls) -> dict:
        vulnerabilities = VulnerabilityRepository.get_all()

        return {
            "total": len(vulnerabilities),
            "by_status": {s: len(VulnerabilityRepository.filter_by_status(s))
                          for s in VulnerabilityBase.get_valid_statuses()},
            "by_level": {lvl: len(VulnerabilityRepository.filter_by_severity_level(lvl))
                         for lvl in VulnerabilityBase.get_valid_severity_levels()},
            "expired": len(cls.list_expired_vulnerabilities()),
            "items": [f"{v}\n  Advice: {v.fix_advice()}" for v in vulnerabilities],
        }


    # Durumun açık (open veya in_fix) sayılıp sayılmadığını döndürür
    @staticmethod
    def _is_status_open(status: str) -> bool:
        return status in {"open", "in_fix"}


    # ID ile zafiyeti bulur, yoksa hata fırlatır
    @staticmethod
    def _get_vulnerability(vuln_id: str) -> VulnerabilityBase:
        vulnerability = VulnerabilityRepository.find(vuln_id)

        if vulnerability is None:
            raise ValueError(f"Given id ({vuln_id}) doesn't match id inside of repository.")

        return vulnerability