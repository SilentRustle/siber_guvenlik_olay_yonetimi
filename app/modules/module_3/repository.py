from .base import (
    IncidentBase,
    IncidentNotFoundError,
    InvalidIncidentDataError,
)


# Güvenlik olaylarını yalnızca önbellekteki bir liste üzerinden yöneten depo sınıfıdır.
class IncidentRepository:
    # Önbellek listesini başlatır.
    def __init__(self) -> None:
        self._incidents: list[IncidentBase] = []

    # Yeni bir olay nesnesini olay kimliğinin benzersizliğini doğrulayarak önbellek listesine ekler.
    def add(self, incident: IncidentBase) -> IncidentBase:
        if not isinstance(incident, IncidentBase):
            raise InvalidIncidentDataError("incident bir IncidentBase nesnesi olmalidir.")
        if any(item.incident_id == incident.incident_id for item in self._incidents):
            raise InvalidIncidentDataError(f"Bu incident_id zaten kayitli: {incident.incident_id}")
        self._incidents.append(incident)
        return incident

    # Kimlik bilgisine göre önbellek listesinden olay kaydını bulur ve döndürür.
    def get(self, incident_id: str) -> IncidentBase:
        if not isinstance(incident_id, str):
            raise InvalidIncidentDataError("incident_id metin (str) tipinde olmalidir.")
        cleaned_id = incident_id.strip()
        if not cleaned_id:
            raise InvalidIncidentDataError("incident_id bos olamaz.")
        for item in self._incidents:
            if item.incident_id == cleaned_id:
                return item
        raise IncidentNotFoundError(f"Olay bulunamadi: {cleaned_id}")

    # Kimlik ile bulma için uyumluluk metodu sağlar.
    def get_by_id(self, incident_id: str) -> IncidentBase:
        return self.get(incident_id)

    # Belirtilen kimlikteki olayı önbellek listesinden siler ve döndürür.
    def remove(self, incident_id: str) -> IncidentBase:
        incident = self.get(incident_id)
        self._incidents.remove(incident)
        return incident

    # Önbellek listesindeki tüm olayların kopya listesini döndürür.
    def list_all(self) -> list[IncidentBase]:
        return list(self._incidents)

    # Belirli duruma sahip olayları önbellek listesinden filtreler.
    def filter_by_status(self, status: str) -> list[IncidentBase]:
        if not isinstance(status, str):
            raise InvalidIncidentDataError("status metin (str) tipinde olmalidir.")
        cleaned = status.strip().lower()
        if cleaned not in IncidentBase.VALID_STATUSES:
            raise InvalidIncidentDataError(f"Gecersiz olay durumu: {status}")
        return [item for item in self._incidents if item.status == cleaned]

    # Belirli öncelik seviyesindeki olayları önbellek listesinden filtreler.
    def filter_by_priority(self, priority: str) -> list[IncidentBase]:
        if not isinstance(priority, str):
            raise InvalidIncidentDataError("priority metin (str) tipinde olmalidir.")
        cleaned = priority.strip().lower()
        if cleaned not in IncidentBase.PRIORITY_WEIGHTS:
            raise InvalidIncidentDataError(f"Gecersiz oncelik seviyesi: {priority}")
        return [item for item in self._incidents if item.priority == cleaned]

    # Belirli varlık kimliğine ait olayları önbellek listesinden filtreler.
    def filter_by_asset(self, asset_id: str) -> list[IncidentBase]:
        cleaned = IncidentBase._validate_non_empty_str(asset_id, "asset_id")
        return [item for item in self._incidents if item.asset_id == cleaned]

    # Önbellek listesindeki toplam olay sayısını döndürür.
    def count(self) -> int:
        return len(self._incidents)

    # Önbellek listesindeki tüm kayıtları temizler.
    def clear(self) -> None:
        self._incidents.clear()
