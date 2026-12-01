from .base import AssetBase


# Bilişim varlıklarını kimliklerine göre bellekte saklar ve yönetir.
class AssetRepository:
    # Boş bir varlık envanteri oluşturur.
    def __init__(self):
        self.__assets = {}

    # Varlık kimliğini doğrular ve baştaki ve sondaki boşlukları temizler.
    @staticmethod
    def _validate_id(asset_id: str) -> str:
        return AssetBase.validate_non_empty_string(asset_id, "asset_id")

    # Varlık nesnesinin ana sınıftan türediğini doğrular.
    @staticmethod
    def _validate_asset(asset: AssetBase) -> None:
        if not isinstance(asset, AssetBase):
            raise TypeError("Yalnızca AssetBase türündeki varlıklar eklenebilir.")

    # Filtre değerinin izin verilen seçeneklerden biri olduğunu doğrular.
    @staticmethod
    def _validate_choice(value: str, field_name: str, allowed_values: tuple) -> str:
        value = AssetBase.validate_non_empty_string(value, field_name).lower()
        if value not in allowed_values:
            raise ValueError(f"Geçersiz {field_name}: {value}. Geçerli değerler: {', '.join(allowed_values)}")
        return value

    # Türkçe I ve İ dahil olmak üzere metinleri harf duyarsız karşılaştırmaya hazırlar.
    @staticmethod
    def _normalize_text(value: str) -> str:
        return value.replace("I", "ı").replace("İ", "i").casefold().replace("ı", "i")

    # Benzersiz kimliğe sahip geçerli bir varlığı envantere ekler.
    def add(self, asset: AssetBase) -> None:
        self._validate_asset(asset)
        asset_id = asset.asset_id
        if self.exists(asset_id):
            raise ValueError(f"Bu varlık kimliği zaten kayıtlı: {asset_id}")
        self.__assets[asset_id] = asset

    # Bütün yeni varlıkları doğruladıktan sonra tek işlemde envantere ekler.
    def add_many(self, assets: list | tuple) -> None:
        if not isinstance(assets, (list, tuple)):
            raise TypeError("Toplu ekleme için liste veya tuple verilmelidir.")
        pending = {}
        for asset in assets:
            self._validate_asset(asset)
            asset_id = asset.asset_id
            if self.exists(asset_id):
                raise ValueError(f"Bu varlık kimliği zaten envanterde kayıtlı: {asset_id}")
            if asset_id in pending:
                raise ValueError(f"Toplu ekleme listesinde tekrarlanan varlık kimliği: {asset_id}")
            pending[asset_id] = asset
        self.__assets.update(pending)

    # Kimliği verilen varlığı siler ve silinen nesneyi döndürür.
    def delete(self, asset_id: str) -> AssetBase:
        asset_id = self._validate_id(asset_id)
        if asset_id not in self.__assets:
            raise KeyError(f"Silinecek varlık bulunamadı: {asset_id}")
        return self.__assets.pop(asset_id)

    # Kimliği verilen varlığı bulur veya kayıt yoksa None döndürür.
    def find_by_id(self, asset_id: str) -> AssetBase | None:
        asset_id = self._validate_id(asset_id)
        return self.__assets.get(asset_id)

    # Envanterdeki bütün varlıkları yeni bir liste içinde döndürür.
    def get_all(self) -> list[AssetBase]:
        return list(self.__assets.values())

    # Verilen kimliğin envanterde bulunup bulunmadığını kontrol eder.
    def exists(self, asset_id: str) -> bool:
        asset_id = self._validate_id(asset_id)
        return asset_id in self.__assets

    # Envanterdeki toplam varlık sayısını döndürür.
    def count(self) -> int:
        return len(self.__assets)

    # Belirtilen kritiklik düzeyine sahip varlıkları listeler.
    def filter_by_criticality(self, criticality: str) -> list[AssetBase]:
        criticality = AssetBase.validate_non_empty_string(criticality, "criticality")
        return self.filter_assets(criticality=criticality)

    # Belirtilen durumdaki varlıkları listeler.
    def filter_by_status(self, status: str) -> list[AssetBase]:
        status = AssetBase.validate_non_empty_string(status, "status")
        return self.filter_assets(status=status)

    # Belirtilen sorumlu birime ait varlıkları listeler.
    def filter_by_unit(self, owner_unit: str) -> list[AssetBase]:
        owner_unit = AssetBase.validate_non_empty_string(owner_unit, "owner_unit")
        return self.filter_assets(owner_unit=owner_unit)

    # Belirtilen varlık türüne ait nesneleri listeler.
    def filter_by_type(self, asset_type: str) -> list[AssetBase]:
        asset_type = AssetBase.validate_non_empty_string(asset_type, "asset_type")
        return self.filter_assets(asset_type=asset_type)

    # Verilen IPv4 adresine sahip bütün varlıkları listeler.
    def find_by_ip(self, ip_address: str) -> list[AssetBase]:
        ip_address = AssetBase.validate_non_empty_string(ip_address, "ip_address")
        return self.filter_assets(ip_address=ip_address)

    # Adında verilen anahtar kelime bulunan varlıkları listeler.
    def search_by_name(self, keyword: str) -> list[AssetBase]:
        keyword = AssetBase.validate_non_empty_string(keyword, "keyword")
        return self.filter_assets(keyword=keyword)

    # Verilen bütün filtreleri doğrular ve kullanılacak ölçütleri hazırlar.
    def _prepare_filters(self, criticality, status, owner_unit, asset_type, ip_address, keyword) -> dict:
        filters = {}
        if criticality is not None:
            filters["criticality"] = self._validate_choice(criticality, "criticality", AssetBase.get_valid_criticalities())
        if status is not None:
            filters["status"] = self._validate_choice(status, "status", AssetBase.get_valid_statuses())
        if owner_unit is not None:
            filters["owner_unit"] = self._normalize_text(AssetBase.validate_non_empty_string(owner_unit, "owner_unit"))
        if asset_type is not None:
            filters["asset_type"] = self._validate_choice(asset_type, "asset_type", ("server", "workstation", "network_device"))
        if ip_address is not None:
            filters["ip_address"] = AssetBase.validate_ip_address(ip_address)
        if keyword is not None:
            filters["keyword"] = self._normalize_text(AssetBase.validate_non_empty_string(keyword, "keyword"))
        return filters

    # Bir varlığın verilen filtrelerin tamamına uyup uymadığını kontrol eder.
    def _matches_filters(self, asset: AssetBase, filters: dict) -> bool:
        if "criticality" in filters and asset.criticality != filters["criticality"]:
            return False
        if "status" in filters and asset.status != filters["status"]:
            return False
        if "owner_unit" in filters and self._normalize_text(asset.owner_unit) != filters["owner_unit"]:
            return False
        if "asset_type" in filters and asset.get_details().get("asset_type") != filters["asset_type"]:
            return False
        if "ip_address" in filters and asset.ip_address != filters["ip_address"]:
            return False
        if "keyword" in filters and filters["keyword"] not in self._normalize_text(asset.name):
            return False
        return True

    # Verilen ölçütlerin tamamını karşılayan varlıkları yeni bir liste olarak döndürür.
    def filter_assets(self, *, criticality: str | None = None, status: str | None = None, owner_unit: str | None = None, asset_type: str | None = None, ip_address: str | None = None, keyword: str | None = None) -> list[AssetBase]:
        filters = self._prepare_filters(criticality, status, owner_unit, asset_type, ip_address, keyword)
        result = []
        for asset in self.__assets.values():
            if self._matches_filters(asset, filters):
                result.append(asset)
        return result
