from abc import ABC, abstractmethod


# Bütün bilişim varlıklarının ortak özelliklerini ve davranışlarını tanımlar.
class AssetBase(ABC):
    VALID_CRITICALITIES = ("low", "medium", "high")
    VALID_STATUSES = ("active", "isolated", "retired")

    # Varlığın ortak özelliklerini doğrulayarak başlatır.
    def __init__(self, asset_id: str, name: str, ip_address: str, owner_unit: str, criticality: str, status: str = "active"):
        self.__asset_id = self.validate_non_empty_string(asset_id, "asset_id")
        self.name = name
        self.ip_address = ip_address
        self.owner_unit = owner_unit
        self.criticality = criticality
        self.status = status

    # Değiştirilemeyen varlık kimliğini döndürür.
    @property
    def asset_id(self) -> str:
        return self.__asset_id

    # Varlığın adını döndürür.
    @property
    def name(self) -> str:
        return self.__name

    # Varlığın adını doğrulayarak günceller.
    @name.setter
    def name(self, value: str):
        self.__name = self.validate_non_empty_string(value, "name")

    # Varlığın IP adresini döndürür.
    @property
    def ip_address(self) -> str:
        return self.__ip_address

    # Varlığın IPv4 adresini doğrulayarak günceller.
    @ip_address.setter
    def ip_address(self, value: str):
        self.__ip_address = self.validate_ip_address(value)

    # Varlıktan sorumlu birimi döndürür.
    @property
    def owner_unit(self) -> str:
        return self.__owner_unit

    # Sorumlu birimi doğrulayarak günceller.
    @owner_unit.setter
    def owner_unit(self, value: str):
        self.__owner_unit = self.validate_non_empty_string(value, "owner_unit")

    # Varlığın kritiklik düzeyini döndürür.
    @property
    def criticality(self) -> str:
        return self.__criticality

    # Kritiklik düzeyini doğrulayarak günceller.
    @criticality.setter
    def criticality(self, value: str):
        value = self.validate_non_empty_string(value, "criticality").lower()
        if value not in self.VALID_CRITICALITIES:
            raise ValueError("Kritiklik low, medium veya high olmalıdır.")
        self.__criticality = value

    # Varlığın mevcut durumunu döndürür.
    @property
    def status(self) -> str:
        return self.__status

    # Durumu doğrular ve kullanım dışı varlığın geri alınmasını engeller.
    @status.setter
    def status(self, value: str):
        value = self.validate_non_empty_string(value, "status").lower()
        if value not in self.VALID_STATUSES:
            raise ValueError("Durum active, isolated veya retired olmalıdır.")
        if hasattr(self, "_AssetBase__status"):
            if self.__status == "retired" and value != "retired":
                raise ValueError("Kullanım dışı varlığın durumu değiştirilemez.")
        self.__status = value

    # Metinsel bir değerin boş olmadığını doğrular ve temizlenmiş değeri döndürür.
    @staticmethod
    def validate_non_empty_string(value: str, field_name: str) -> str:
        if not isinstance(value, str):
            raise TypeError(f"{field_name} metin türünde olmalıdır.")
        value = value.strip()
        if not value:
            raise ValueError(f"{field_name} boş bırakılamaz.")
        return value

    # IPv4 adresinin dört geçerli sayısal parçadan oluştuğunu doğrular.
    @staticmethod
    def validate_ip_address(value: str) -> str:
        value = AssetBase.validate_non_empty_string(value, "ip_address")
        parts = value.split(".")
        if len(parts) != 4:
            raise ValueError("IPv4 adresi dört parçadan oluşmalıdır.")
        for part in parts:
            if not part.isascii() or not part.isdigit():
                raise ValueError("IPv4 adresinin parçaları yalnızca rakam içermelidir.")
            if len(part) > 3:
                raise ValueError("IPv4 adresinin her parçası en fazla üç rakam içermelidir.")
            if len(part) > 1 and part.startswith("0"):
                raise ValueError("IPv4 adresinin parçalarında gereksiz baştaki sıfırlar bulunamaz.")
            if int(part) > 255:
                raise ValueError("IPv4 adresinin her parçası 0 ile 255 arasında olmalıdır.")
        return value

    # Sınıfın kabul ettiği kritiklik düzeylerini döndürür.
    @classmethod
    def get_valid_criticalities(cls) -> tuple:
        return cls.VALID_CRITICALITIES

    # Sınıfın kabul ettiği durum değerlerini döndürür.
    @classmethod
    def get_valid_statuses(cls) -> tuple:
        return cls.VALID_STATUSES

    # Varlığın aktif olup olmadığını kontrol eder.
    def is_active(self) -> bool:
        return self.status == "active"

    # Varlığın izole olup olmadığını kontrol eder.
    def is_isolated(self) -> bool:
        return self.status == "isolated"

    # Varlığın yüksek kritiklik düzeyinde olup olmadığını kontrol eder.
    def is_critical(self) -> bool:
        return self.criticality == "high"

    # Varlığın ortak özelliklerini yeni bir sözlük olarak döndürür.
    def get_common_details(self) -> dict:
        return {
            "asset_id": self.asset_id,
            "name": self.name,
            "ip_address": self.ip_address,
            "owner_unit": self.owner_unit,
            "criticality": self.criticality,
            "status": self.status
        }

    # Varlığı okunabilir bir metin biçiminde temsil eder.
    def __str__(self) -> str:
        return f"{self.asset_id} - {self.name} ({self.ip_address}) | {self.owner_unit} | Kritiklik: {self.criticality} | Durum: {self.status}"

    # Alt sınıfın kendine özgü risk puanını hesaplamasını zorunlu kılar.
    @abstractmethod
    def calculate_risk_score(self) -> int:
        pass

    # Alt sınıfın ortak ve türe özgü bilgilerini sözlük olarak döndürmesini zorunlu kılar.
    @abstractmethod
    def get_details(self) -> dict:
        pass