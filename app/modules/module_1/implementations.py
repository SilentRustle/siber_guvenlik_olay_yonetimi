from .base import AssetBase
from .repository import AssetRepository
from copy import deepcopy

CRITICALITY_POINTS = {"low": 10, "medium": 25, "high": 40}
COMMON_FIELDS = ("asset_id", "name", "ip_address", "owner_unit", "criticality")


# Boolean değerlerin doğru veri tipinde olduğunu doğrular.
def validate_boolean(value: bool, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise TypeError(f"{field_name} True veya False olmalıdır.")
    return value


# Tam sayı değerlerini ve alt sınırlarını doğrular.
def validate_integer(value: int, field_name: str, minimum: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"{field_name} tam sayı olmalıdır.")
    if value < minimum:
        raise ValueError(f"{field_name} en az {minimum} olmalıdır.")
    return value


# Varlığın kritiklik düzeyini ortak risk puanına dönüştürür.
def get_criticality_points(criticality: str) -> int:
    if criticality not in CRITICALITY_POINTS:
        raise ValueError("Geçersiz kritiklik düzeyi.")
    return CRITICALITY_POINTS[criticality]


# Sözlükten nesne oluşturmak için gerekli ve izin verilen alanları kontrol eder.
def validate_asset_data(data: dict, extra_fields: tuple, asset_type: str) -> None:
    if not isinstance(data, dict):
        raise TypeError("Varlık verisi sözlük olmalıdır.")
    required_fields = COMMON_FIELDS + extra_fields
    for field in required_fields:
        if field not in data:
            raise ValueError(f"Zorunlu varlık alanı eksik: {field}")
    allowed_fields = required_fields + ("status", "asset_type")
    for field in data:
        if field not in allowed_fields:
            raise ValueError(f"Bilinmeyen varlık alanı: {field}")
    if "asset_type" in data and data["asset_type"] != asset_type:
        raise ValueError(f"Varlık türü {asset_type} olmalıdır.")


# Kurumun sunucularını ve sunucuya özgü güvenlik özelliklerini temsil eder.
class ServerAsset(AssetBase):
    # Ortak ve sunucuya özgü özellikleri doğrulayarak başlatır.
    def __init__(self, asset_id: str, name: str, ip_address: str, owner_unit: str, criticality: str,
                 operating_system: str, backup_enabled: bool, is_updated: bool, internet_exposed: bool,
                 status: str = "active"):
        super().__init__(asset_id, name, ip_address, owner_unit, criticality, status)
        self.operating_system = operating_system
        self.backup_enabled = backup_enabled
        self.is_updated = is_updated
        self.internet_exposed = internet_exposed

    # Sunucunun işletim sistemini döndürür.
    @property
    def operating_system(self) -> str:
        return self.__operating_system

    # İşletim sistemi bilgisini doğrulayarak günceller.
    @operating_system.setter
    def operating_system(self, value: str):
        self.__operating_system = self.validate_non_empty_string(value, "operating_system")

    # Yedekleme durumunu döndürür.
    @property
    def backup_enabled(self) -> bool:
        return self.__backup_enabled

    # Yedekleme durumunu doğrulayarak günceller.
    @backup_enabled.setter
    def backup_enabled(self, value: bool):
        self.__backup_enabled = validate_boolean(value, "backup_enabled")

    # Güvenlik güncellemelerinin tamamlanma durumunu döndürür.
    @property
    def is_updated(self) -> bool:
        return self.__is_updated

    # Güncelleme durumunu doğrulayarak günceller.
    @is_updated.setter
    def is_updated(self, value: bool):
        self.__is_updated = validate_boolean(value, "is_updated")

    # Sunucunun internete açıklık bilgisini döndürür.
    @property
    def internet_exposed(self) -> bool:
        return self.__internet_exposed

    # İnternete açıklık bilgisini doğrulayarak günceller.
    @internet_exposed.setter
    def internet_exposed(self, value: bool):
        self.__internet_exposed = validate_boolean(value, "internet_exposed")

    # Sunucu riskini oluşturan puan bileşenlerini döndürür.
    def get_risk_factors(self) -> dict:
        return {
            "criticality": get_criticality_points(self.criticality),
            "missing_updates": 0 if self.is_updated else 25,
            "internet_exposure": 20 if self.internet_exposed else 0,
            "missing_backup": 0 if self.backup_enabled else 15
        }

    # Sunucunun güncel risk puanını hesaplar.
    def calculate_risk_score(self) -> int:
        return sum(self.get_risk_factors().values())

    # Ortak ve sunucuya özgü bilgileri yeni bir sözlükte birleştirir.
    def get_details(self) -> dict:
        details = self.get_common_details()
        details["asset_type"] = "server"
        details["operating_system"] = self.operating_system
        details["backup_enabled"] = self.backup_enabled
        details["is_updated"] = self.is_updated
        details["internet_exposed"] = self.internet_exposed
        return details

    # Sözlük verilerinden yeni bir sunucu nesnesi oluşturur.
    @classmethod
    def from_dict(cls, data: dict):
        validate_asset_data(data, ("operating_system", "backup_enabled", "is_updated", "internet_exposed"), "server")
        return cls(data["asset_id"], data["name"], data["ip_address"], data["owner_unit"], data["criticality"],
                   data["operating_system"], data["backup_enabled"], data["is_updated"], data["internet_exposed"],
                   data.get("status", "active"))

    # Ortak varlık bilgilerine sunucuya özgü okunabilir bilgileri ekler.
    def __str__(self) -> str:
        return f"[Sunucu] {super().__str__()} | İşletim sistemi: {self.operating_system} | Risk: {self.calculate_risk_score()}"


# Kurumun iş istasyonlarını ve kullanıcı güvenliği özelliklerini temsil eder.
class WorkstationAsset(AssetBase):
    # Ortak ve iş istasyonuna özgü özellikleri doğrulayarak başlatır.
    def __init__(self, asset_id: str, name: str, ip_address: str, owner_unit: str, criticality: str,
                 username: str, antivirus_enabled: bool, disk_encrypted: bool, has_admin_privileges: bool,
                 status: str = "active"):
        super().__init__(asset_id, name, ip_address, owner_unit, criticality, status)
        self.username = username
        self.antivirus_enabled = antivirus_enabled
        self.disk_encrypted = disk_encrypted
        self.has_admin_privileges = has_admin_privileges

    # İş istasyonunun kullanıcı adını döndürür.
    @property
    def username(self) -> str:
        return self.__username

    # Kullanıcı adını doğrulayarak günceller.
    @username.setter
    def username(self, value: str):
        self.__username = self.validate_non_empty_string(value, "username")

    # Antivirüs korumasının durumunu döndürür.
    @property
    def antivirus_enabled(self) -> bool:
        return self.__antivirus_enabled

    # Antivirüs durumunu doğrulayarak günceller.
    @antivirus_enabled.setter
    def antivirus_enabled(self, value: bool):
        self.__antivirus_enabled = validate_boolean(value, "antivirus_enabled")

    # Disk şifrelemesinin durumunu döndürür.
    @property
    def disk_encrypted(self) -> bool:
        return self.__disk_encrypted

    # Disk şifreleme durumunu doğrulayarak günceller.
    @disk_encrypted.setter
    def disk_encrypted(self, value: bool):
        self.__disk_encrypted = validate_boolean(value, "disk_encrypted")

    # Kullanıcının yönetici yetkisi olup olmadığını döndürür.
    @property
    def has_admin_privileges(self) -> bool:
        return self.__has_admin_privileges

    # Yönetici yetkisi bilgisini doğrulayarak günceller.
    @has_admin_privileges.setter
    def has_admin_privileges(self, value: bool):
        self.__has_admin_privileges = validate_boolean(value, "has_admin_privileges")

    # İş istasyonu riskini oluşturan puan bileşenlerini döndürür.
    def get_risk_factors(self) -> dict:
        return {
            "criticality": get_criticality_points(self.criticality),
            "missing_antivirus": 0 if self.antivirus_enabled else 25,
            "admin_privileges": 20 if self.has_admin_privileges else 0,
            "missing_disk_encryption": 0 if self.disk_encrypted else 15
        }

    # İş istasyonunun güncel risk puanını hesaplar.
    def calculate_risk_score(self) -> int:
        return sum(self.get_risk_factors().values())

    # Ortak ve iş istasyonuna özgü bilgileri yeni bir sözlükte birleştirir.
    def get_details(self) -> dict:
        details = self.get_common_details()
        details["asset_type"] = "workstation"
        details["username"] = self.username
        details["antivirus_enabled"] = self.antivirus_enabled
        details["disk_encrypted"] = self.disk_encrypted
        details["has_admin_privileges"] = self.has_admin_privileges
        return details

    # Sözlük verilerinden yeni bir iş istasyonu nesnesi oluşturur.
    @classmethod
    def from_dict(cls, data: dict):
        validate_asset_data(data, ("username", "antivirus_enabled", "disk_encrypted", "has_admin_privileges"), "workstation")
        return cls(data["asset_id"], data["name"], data["ip_address"], data["owner_unit"], data["criticality"],
                   data["username"], data["antivirus_enabled"], data["disk_encrypted"], data["has_admin_privileges"],
                   data.get("status", "active"))

    # Ortak varlık bilgilerine iş istasyonuna özgü okunabilir bilgileri ekler.
    def __str__(self) -> str:
        return f"[İş İstasyonu] {super().__str__()} | Kullanıcı: {self.username} | Risk: {self.calculate_risk_score()}"


# Kurumun fiziksel ağ cihazlarını ve güvenlik özelliklerini temsil eder.
class NetworkDeviceAsset(AssetBase):
    # Ortak ve ağ cihazına özgü özellikleri doğrulayarak başlatır.
    def __init__(self, asset_id: str, name: str, ip_address: str, owner_unit: str, criticality: str,
                 device_type: str, port_count: int, unused_enabled_ports: int, firmware_updated: bool,
                 status: str = "active"):
        super().__init__(asset_id, name, ip_address, owner_unit, criticality, status)
        self.device_type = device_type
        self.__unused_enabled_ports = 0
        self.port_count = port_count
        self.unused_enabled_ports = unused_enabled_ports
        self.firmware_updated = firmware_updated

    # Ağ cihazının türünü döndürür.
    @property
    def device_type(self) -> str:
        return self.__device_type

    # Cihaz türünü doğrulayarak günceller.
    @device_type.setter
    def device_type(self, value: str):
        self.__device_type = self.validate_non_empty_string(value, "device_type")

    # Toplam fiziksel port sayısını döndürür.
    @property
    def port_count(self) -> int:
        return self.__port_count

    # Toplam port sayısını mevcut kullanılmayan etkin port sayısını koruyarak günceller.
    @port_count.setter
    def port_count(self, value: int):
        value = validate_integer(value, "port_count", 1)
        if value < self.unused_enabled_ports:
            raise ValueError("Toplam port sayısı, kullanılmayan etkin port sayısından az olamaz.")
        self.__port_count = value

    # Kullanılmayan fakat etkin bırakılan port sayısını döndürür.
    @property
    def unused_enabled_ports(self) -> int:
        return self.__unused_enabled_ports

    # Kullanılmayan etkin port sayısını toplam port sayısına göre doğrular.
    @unused_enabled_ports.setter
    def unused_enabled_ports(self, value: int):
        value = validate_integer(value, "unused_enabled_ports", 0)
        if value > self.port_count:
            raise ValueError("Kullanılmayan etkin port sayısı toplam port sayısını aşamaz.")
        self.__unused_enabled_ports = value

    # Firmware güncelleme durumunu döndürür.
    @property
    def firmware_updated(self) -> bool:
        return self.__firmware_updated

    # Firmware güncelleme durumunu doğrulayarak günceller.
    @firmware_updated.setter
    def firmware_updated(self, value: bool):
        self.__firmware_updated = validate_boolean(value, "firmware_updated")

    # Kullanılmayan etkin portların toplam portlara oranını hesaplar.
    def get_unused_port_ratio(self) -> float:
        return self.unused_enabled_ports / self.port_count

    # Ağ cihazı riskini oluşturan puan bileşenlerini döndürür.
    def get_risk_factors(self) -> dict:
        return {
            "criticality": get_criticality_points(self.criticality),
            "missing_firmware_update": 0 if self.firmware_updated else 35,
            "unused_enabled_ports": 25 * self.get_unused_port_ratio()
        }

    # Ağ cihazının risk puanını en yakın tam sayıya yuvarlar.
    def calculate_risk_score(self) -> int:
        return round(sum(self.get_risk_factors().values()))

    # Ortak ve ağ cihazına özgü bilgileri yeni bir sözlükte birleştirir.
    def get_details(self) -> dict:
        details = self.get_common_details()
        details["asset_type"] = "network_device"
        details["device_type"] = self.device_type
        details["port_count"] = self.port_count
        details["unused_enabled_ports"] = self.unused_enabled_ports
        details["firmware_updated"] = self.firmware_updated
        return details

    # Sözlük verilerinden yeni bir ağ cihazı nesnesi oluşturur.
    @classmethod
    def from_dict(cls, data: dict):
        validate_asset_data(data, ("device_type", "port_count", "unused_enabled_ports", "firmware_updated"), "network_device")
        return cls(data["asset_id"], data["name"], data["ip_address"], data["owner_unit"], data["criticality"],
                   data["device_type"], data["port_count"], data["unused_enabled_ports"], data["firmware_updated"],
                   data.get("status", "active"))

    # Ortak varlık bilgilerine ağ cihazına özgü okunabilir bilgileri ekler.
    def __str__(self) -> str:
        return f"[Ağ Cihazı] {super().__str__()} | Tür: {self.device_type} | Port: {self.port_count} | Risk: {self.calculate_risk_score()}"


# Varlık envanterinin iş kurallarını ve analizlerini yönetir.
class AssetService:
    # Servisi mevcut bir repository ile ilişkilendirir.
    def __init__(self, repository: AssetRepository):
        if not isinstance(repository, AssetRepository):
            raise TypeError("Geçerli bir AssetRepository verilmelidir.")
        self.__repository = repository

    # Yeni varlığı envantere ekler ve döndürür.
    def add_asset(self, asset: AssetBase) -> AssetBase:
        self.__repository.add(asset)
        return asset

    # Kimliği verilen varlığı veya bulunamadığında None döndürür.
    def get_asset(self, asset_id: str) -> AssetBase | None:
        return self.__repository.find_by_id(asset_id)

    # Güncellenebilir alanları belirler ve kimlik ile tür değişimini engeller.
    @staticmethod
    def _validate_update_fields(asset: AssetBase, changes: dict) -> None:
        allowed = set(asset.get_details()) - {"asset_id", "asset_type"}
        for field in changes:
            if field not in allowed or not isinstance(getattr(type(asset), field, None), property):
                raise ValueError(f"Güncellenemeyen alan: {field}")

    # Port alanlarının geçerli bir sırayla güncellenmesini sağlar.
    @staticmethod
    def _apply_changes(asset: AssetBase, changes: dict) -> None:
        changes = changes.copy()
        if isinstance(asset, NetworkDeviceAsset) and "port_count" in changes and "unused_enabled_ports" in changes:
            total = validate_integer(changes.pop("port_count"), "port_count", 1)
            unused = validate_integer(changes.pop("unused_enabled_ports"), "unused_enabled_ports", 0)
            if unused > total:
                raise ValueError("Kullanılmayan etkin port sayısı toplamı aşamaz.")
            if total < asset.unused_enabled_ports:
                asset.unused_enabled_ports = unused
                asset.port_count = total
            else:
                asset.port_count = total
                asset.unused_enabled_ports = unused
        for field, value in changes.items():
            setattr(asset, field, value)

    # Tüm değişiklikleri önce kopyada doğrular, sonra mevcut nesneye uygular.
    def update_asset(self, asset_id: str, **changes) -> AssetBase | None:
        asset = self.get_asset(asset_id)
        if asset is None:
            return None
        self._validate_update_fields(asset, changes)
        candidate = deepcopy(asset)
        self._apply_changes(candidate, changes)
        self._apply_changes(asset, changes)
        return asset

    # Durum geçişinin beklenen başlangıç durumundan yapılmasını doğrular.
    @staticmethod
    def _validate_transition(asset: AssetBase, expected: str, target: str) -> None:
        if asset.status != expected:
            raise ValueError(f"{asset.asset_id}: {asset.status} durumundan {target} durumuna geçilemez.")

    # Tek bir varlığın durumunu kontrollü biçimde değiştirir.
    def _change_status(self, asset_id: str, expected: str, target: str) -> AssetBase | None:
        asset = self.get_asset(asset_id)
        if asset is None:
            return None
        self._validate_transition(asset, expected, target)
        asset.status = target
        return asset

    # Aktif varlığı simülasyon kapsamında ağdan izole eder.
    def isolate_asset(self, asset_id: str) -> AssetBase | None:
        return self._change_status(asset_id, "active", "isolated")

    # İzole edilmiş varlığı yeniden aktif duruma getirir.
    def restore_asset(self, asset_id: str) -> AssetBase | None:
        return self._change_status(asset_id, "isolated", "active")

    # Varlığı kalıcı olarak kullanım dışı bırakır.
    def retire_asset(self, asset_id: str) -> AssetBase | None:
        asset = self.get_asset(asset_id)
        if asset is None:
            return None
        if asset.status == "retired":
            raise ValueError("Varlık zaten kullanım dışıdır.")
        asset.status = "retired"
        return asset

    # Yalnızca kullanım dışı varlığın kaydını siler.
    def delete_asset(self, asset_id: str) -> AssetBase | None:
        asset = self.get_asset(asset_id)
        if asset is None:
            return None
        if asset.status != "retired":
            raise ValueError("Yalnızca kullanım dışı varlıklar silinebilir.")
        return self.__repository.delete(asset_id)

    # Toplu durum değişikliği öncesinde tüm kimlikleri ve geçişleri doğrular.
    def _prepare_transitions(self, asset_ids: list | tuple, expected: str, target: str) -> list[AssetBase] | None:
        if not isinstance(asset_ids, (list, tuple)):
            raise TypeError("Varlık kimlikleri liste veya tuple olmalıdır.")
        assets = []
        seen = set()
        for asset_id in asset_ids:
            asset = self.get_asset(asset_id)
            if asset is None:
                return None
            if asset.asset_id in seen:
                raise ValueError(f"Tekrarlanan varlık kimliği: {asset.asset_id}")
            self._validate_transition(asset, expected, target)
            seen.add(asset.asset_id)
            assets.append(asset)
        return assets

    # Tüm geçişler doğrulandığında varlıkların durumlarını değiştirir.
    def _change_many(self, asset_ids: list | tuple, expected: str, target: str) -> list[AssetBase] | None:
        assets = self._prepare_transitions(asset_ids, expected, target)
        if assets is None:
            return None
        for asset in assets:
            asset.status = target
        return assets

    # Aktif varlıkları topluca izole eder.
    def isolate_many(self, asset_ids: list | tuple) -> list[AssetBase] | None:
        return self._change_many(asset_ids, "active", "isolated")

    # İzole edilmiş varlıkları topluca aktif duruma getirir.
    def restore_many(self, asset_ids: list | tuple) -> list[AssetBase] | None:
        return self._change_many(asset_ids, "isolated", "active")

    # Belirtilen birimin varlıklarını listeler.
    def list_by_unit(self, owner_unit: str) -> list[AssetBase]:
        return self.__repository.filter_by_unit(owner_unit)

    # Yüksek kritiklikteki varlıkları listeler.
    def list_critical_assets(self) -> list[AssetBase]:
        return self.__repository.filter_by_criticality("high")

    # Varlığın türe özgü risk hesaplama metodunu çağırır.
    def calculate_asset_risk(self, asset_id: str) -> int | None:
        asset = self.get_asset(asset_id)
        if asset is None:
            return None
        return asset.calculate_risk_score()

    # Risk puanının geçerli tam sayı aralığında olduğunu doğrular.
    @staticmethod
    def _validate_risk_score(score: int) -> int:
        score = validate_integer(score, "risk_score", 0)
        if score > 100:
            raise ValueError("Risk puanı 100 değerini aşamaz.")
        return score

    # Risk puanını dört seviyeden birine dönüştürür.
    @staticmethod
    def get_risk_level(score: int) -> str:
        score = AssetService._validate_risk_score(score)
        if score < 25:
            return "low"
        if score < 50:
            return "medium"
        if score < 75:
            return "high"
        return "very_high"

    # Rapor kapsamındaki varlıkları seçer.
    def _risk_assets(self, include_retired: bool, owner_unit: str | None = None) -> list[AssetBase]:
        validate_boolean(include_retired, "include_retired")
        assets = self.__repository.get_all() if owner_unit is None else self.list_by_unit(owner_unit)
        if include_retired:
            return assets
        return [asset for asset in assets if asset.status != "retired"]

    # Risk puanına göre azalan, eşitlikte kimliğe göre artan sıralama yapar.
    def rank_assets_by_risk(self, include_retired: bool = False, owner_unit: str | None = None) -> list[AssetBase]:
        assets = self._risk_assets(include_retired, owner_unit)
        return sorted(assets, key=lambda asset: (-asset.calculate_risk_score(), asset.asset_id))

    # Belirtilen risk eşiğine ulaşan veya aşan varlıkları listeler.
    def list_high_risk_assets(self, minimum_score: int = 50, include_retired: bool = False) -> list[AssetBase]:
        minimum_score = self._validate_risk_score(minimum_score)
        return [asset for asset in self.rank_assets_by_risk(include_retired) if asset.calculate_risk_score() >= minimum_score]

    # Verilen varlıkların ortalama riskini hesaplar; boş grupta None döndürür.
    @staticmethod
    def _average_risk(assets: list[AssetBase]) -> float | None:
        if not assets:
            return None
        return round(sum(asset.calculate_risk_score() for asset in assets) / len(assets), 2)

    # Rapor kapsamındaki varlıkların ortalama riskini döndürür.
    def calculate_average_risk(self, include_retired: bool = False, owner_unit: str | None = None) -> float | None:
        return self._average_risk(self._risk_assets(include_retired, owner_unit))

    # Varlıkların durumlarına göre dağılımını hesaplar.
    @staticmethod
    def _status_statistics(assets: list[AssetBase]) -> dict:
        counts = dict.fromkeys(AssetBase.get_valid_statuses(), 0)
        for asset in assets:
            counts[asset.status] += 1
        return counts

    # Tüm envanterin durum dağılımını döndürür.
    def get_status_statistics(self) -> dict:
        return self._status_statistics(self.__repository.get_all())

    # Varlıkların türlerine göre dağılımını hesaplar.
    @staticmethod
    def _type_statistics(assets: list[AssetBase]) -> dict:
        counts = dict.fromkeys(("server", "workstation", "network_device"), 0)
        for asset in assets:
            asset_type = asset.get_details().get("asset_type", type(asset).__name__)
            counts[asset_type] = counts.get(asset_type, 0) + 1
        return counts

    # Tüm envanterin tür dağılımını döndürür.
    def get_type_statistics(self) -> dict:
        return self._type_statistics(self.__repository.get_all())

    # Varlıkların kritiklik dağılımını hesaplar.
    @staticmethod
    def _criticality_statistics(assets: list[AssetBase]) -> dict:
        counts = dict.fromkeys(AssetBase.get_valid_criticalities(), 0)
        for asset in assets:
            counts[asset.criticality] += 1
        return counts

    # Envanter ve risk kapsamlarını ayrı tutarak özet oluşturur.
    def _build_summary(self, assets: list[AssetBase], include_retired: bool) -> dict:
        validate_boolean(include_retired, "include_retired")
        risk_assets = assets if include_retired else [asset for asset in assets if asset.status != "retired"]
        summary = {}
        summary["total_assets"] = len(assets)
        summary["status_counts"] = self._status_statistics(assets)
        summary["type_counts"] = self._type_statistics(assets)
        summary["criticality_counts"] = self._criticality_statistics(assets)
        summary["risk_asset_count"] = len(risk_assets)
        summary["average_risk"] = self._average_risk(risk_assets)
        summary["high_risk_count"] = sum(asset.calculate_risk_score() >= 50 for asset in risk_assets)
        summary["include_retired"] = include_retired
        return summary

    # Kurumun bütün varlıklarının envanter özetini oluşturur.
    def get_inventory_summary(self, include_retired: bool = False) -> dict:
        return self._build_summary(self.__repository.get_all(), include_retired)

    # Belirtilen birimin envanter ve risk özetini oluşturur.
    def get_unit_summary(self, owner_unit: str, include_retired: bool = False) -> dict:
        owner_unit = AssetBase.validate_non_empty_string(owner_unit, "owner_unit")
        summary = self._build_summary(self.list_by_unit(owner_unit), include_retired)
        summary["owner_unit"] = owner_unit
        return summary

    # Her varlığın ayrıntılarını ve risk gerekçelerini sıralı rapora dönüştürür.
    def get_risk_report(self, include_retired: bool = False, owner_unit: str | None = None) -> list[dict]:
        report = []
        for asset in self.rank_assets_by_risk(include_retired, owner_unit):
            details = asset.get_details()
            score = asset.calculate_risk_score()
            details["risk_score"] = score
            details["risk_level"] = self.get_risk_level(score)
            details["risk_factors"] = asset.get_risk_factors() if hasattr(asset, "get_risk_factors") else None
            report.append(details)
        return report
