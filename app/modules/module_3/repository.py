import json
from pathlib import Path
from typing import Any

from modul_3.base import IncidentBase


class IncidentRepository:
    def __init__(self) -> None:
        self._incidents: dict[str, IncidentBase] = {}

    def add(self, incident: IncidentBase) -> IncidentBase:
        if not isinstance(incident, IncidentBase):
            raise TypeError("incident bir IncidentBase nesnesi olmalidir.")
        if incident.incident_id in self._incidents:
            raise ValueError(f"Bu incident_id zaten kayitli: {incident.incident_id}")
        self._incidents[incident.incident_id] = incident
        return incident

    def get(self, incident_id: str) -> IncidentBase:
        if not isinstance(incident_id, str):
            raise TypeError("incident_id metin (str) tipinde olmalidir.")
        cleaned_id = incident_id.strip()
        if not cleaned_id:
            raise ValueError("incident_id bos olamaz.")
        if cleaned_id not in self._incidents:
            raise ValueError(f"Olay bulunamadi: {cleaned_id}")
        return self._incidents[cleaned_id]

    def remove(self, incident_id: str) -> IncidentBase:
        incident = self.get(incident_id)
        del self._incidents[incident.incident_id]
        return incident

    def list_all(self) -> list[IncidentBase]:
        return list(self._incidents.values())

    def count(self) -> int:
        return len(self._incidents)

    def clear(self) -> None:
        self._incidents.clear()

    def to_json(self, indent: int = 2) -> str:
        payload = [item.to_dict() for item in self._incidents.values()]
        return json.dumps(payload, indent=indent, ensure_ascii=False)

    def save_to_file(self, file_path: str | Path) -> None:
        if not isinstance(file_path, (str, Path)):
            raise TypeError("file_path str veya Path tipinde olmalidir.")
        path = Path(file_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.to_json(), encoding="utf-8")

    @classmethod
    def from_json_list(cls, items: list[dict[str, Any]], registry: dict[str, type[IncidentBase]]) -> "IncidentRepository":
        if not isinstance(items, list):
            raise TypeError("items bir liste (list) olmalidir.")
        if not isinstance(registry, dict) or not registry:
            raise ValueError("registry bos olmayan bir sinif sozlugu olmalidir.")

        repo = cls()
        for raw in items:
            if not isinstance(raw, dict):
                raise TypeError("Her kayit bir sozluk (dict) olmalidir.")
            inc_type = raw.get("type")
            if not isinstance(inc_type, str) or inc_type not in registry:
                raise ValueError(f"Bilinmeyen veya gecersiz olay tipi: {inc_type}")
            incident_obj = registry[inc_type].from_dict(raw)
            repo.add(incident_obj)
        return repo

    @classmethod
    def load_from_file(cls, file_path: str | Path, registry: dict[str, type[IncidentBase]]) -> "IncidentRepository":
        if not isinstance(file_path, (str, Path)):
            raise TypeError("file_path str veya Path tipinde olmalidir.")
        path = Path(file_path)
        if not path.exists():
            raise ValueError(f"Dosya bulunamadi: {path}")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError(f"Gecersiz JSON icerigi: {path}") from exc
        return cls.from_json_list(data, registry)
