import json
from typing import Dict, List, Optional, Any
from app.modules.module_4.base import ResponseActionBase
from app.modules.module_4.exceptions import (
    ActionNotFoundError,
    DuplicateActionError,
    InvalidActionDataError,
)

# Müdahale görevlerinin bellekte ve JSON dosyasında yönetimini sağlayan depo sınıfıdır.
class ResponseRepository:
    # Depo veri yapısını ve isteğe bağlı dosya yolunu başlatır.
    def __init__(self, storage_path: Optional[str] = None) -> None:
        self._actions: Dict[str, ResponseActionBase] = {}
        self._storage_path = storage_path

    # Depoya yeni bir müdahale görevi kaydı ekler.
    def add(self, action: ResponseActionBase) -> ResponseActionBase:
        if not isinstance(action, ResponseActionBase):
            raise InvalidActionDataError("Depoya yalnızca ResponseActionBase türevleri eklenebilir.")
        if action.action_id in self._actions:
            raise DuplicateActionError(f"'{action.action_id}' kimlikli görev zaten mevcut.")
        self._actions[action.action_id] = action
        self._sync_to_file()
        return action

    # Mevcut bir müdahale görevi kaydını günceller.
    def update(self, action: ResponseActionBase) -> ResponseActionBase:
        if not isinstance(action, ResponseActionBase):
            raise InvalidActionDataError("Güncellenecek nesne ResponseActionBase türevi olmalıdır.")
        if action.action_id not in self._actions:
            raise ActionNotFoundError(f"'{action.action_id}' kimlikli görev bulunamadı.")
        self._actions[action.action_id] = action
        self._sync_to_file()
        return action

    # Verilen kimliğe sahip müdahale görevini depodan siler.
    def delete(self, action_id: str) -> bool:
        if action_id not in self._actions:
            raise ActionNotFoundError(f"Silinecek görev bulunamadı: {action_id}")
        del self._actions[action_id]
        self._sync_to_file()
        return True

    # Verilen kimliğe sahip müdahale görevini döndürür.
    def get_by_id(self, action_id: str) -> ResponseActionBase:
        if action_id not in self._actions:
            raise ActionNotFoundError(f"'{action_id}' kimlikli görev bulunamadı.")
        return self._actions[action_id]

    # Kayıtlı tüm müdahale görevlerinin listesini döndürür.
    def get_all(self) -> List[ResponseActionBase]:
        return list(self._actions.values())

    # Belirtilen sorumluya atanmış görevleri filtreler.
    def filter_by_assignee(self, assignee: str) -> List[ResponseActionBase]:
        if not isinstance(assignee, str) or not assignee.strip():
            raise InvalidActionDataError("Filtreleme için geçerli bir sorumlu adı girilmelidir.")
        target = assignee.strip().lower()
        return [act for act in self._actions.values() if act.assignee.lower() == target]

    # Belirtilen duruma sahip görevleri filtreler.
    def filter_by_status(self, status: str) -> List[ResponseActionBase]:
        if status not in ResponseActionBase.VALID_STATUSES:
            raise InvalidActionDataError(f"Geçersiz filtre durumu: {status}")
        return [act for act in self._actions.values() if act.status == status]

    # Belirtilen güvenlik olayına bağlı tüm müdahale görevlerini filtreler.
    def filter_by_incident(self, incident_id: str) -> List[ResponseActionBase]:
        if not isinstance(incident_id, str) or not incident_id.strip():
            raise InvalidActionDataError("Geçerli bir incident_id girilmelidir.")
        target = incident_id.strip()
        return [act for act in self._actions.values() if act.incident_id == target]

    # Teslim tarihi geçmiş aktif görevleri filtreler.
    def filter_overdue(self, reference_date: Optional[str] = None) -> List[ResponseActionBase]:
        return [act for act in self._actions.values() if act.is_overdue(reference_date)]

    # Belirli bir müdahale alt sınıfı türündeki görevleri filtreler.
    def filter_by_action_type(self, action_type_name: str) -> List[ResponseActionBase]:
        return [
            act for act in self._actions.values()
            if act.__class__.__name__.lower() == action_type_name.strip().lower()
        ]

    # Depodaki toplam kayıt sayısını döndürür.
    def count(self) -> int:
        return len(self._actions)

    # Durum bazlı görev dağılım sayılarını sözlük olarak döndürür.
    def count_by_status(self) -> Dict[str, int]:
        counts = {status: 0 for status in ResponseActionBase.VALID_STATUSES}
        for action in self._actions.values():
            counts[action.status] += 1
        return counts

    # Depodaki tüm kayıtları temizler.
    def clear(self) -> None:
        self._actions.clear()
        self._sync_to_file()

    # Kayıtları tanımlı JSON dosyasına yazar.
    def _sync_to_file(self) -> None:
        if not self._storage_path:
            return
        serialized = [action.to_dict() for action in self._actions.values()]
        with open(self._storage_path, "w", encoding="utf-8") as file_obj:
            json.dump(serialized, file_obj, ensure_ascii=False, indent=2)

    # Depo kayıtlarını JSON formatında metin olarak dışa aktarır.
    def export_as_json(self) -> str:
        serialized = [action.to_dict() for action in self._actions.values()]
        return json.dumps(serialized, ensure_ascii=False, indent=2)

    # Depo istatistik özetini sözlük olarak döndürür.
    def get_summary_metrics(self) -> Dict[str, Any]:
        return {
            "total_actions": self.count(),
            "by_status": self.count_by_status(),
            "unique_assignees": len({act.assignee for act in self._actions.values()}),
            "unique_incidents": len({act.incident_id for act in self._actions.values()}),
        }
