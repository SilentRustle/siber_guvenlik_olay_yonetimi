from app.modules.module_4.base import ResponseActionBase


# Müdahale aksiyonlarını bellek içi depoda saklayan, güncelleyen ve sorgulayan depo sınıfı.
class ResponseRepository:
    # Aksiyon sözlüklerini ve anlık kayıt anlık görüntülerini başlatır.
    def __init__(self, initial_records: dict[str, ResponseActionBase] | None = None) -> None:
        self._actions: dict[str, ResponseActionBase] = {}
        self._snapshots: dict[str, dict[str, object]] = {}
        if initial_records is not None:
            if not isinstance(initial_records, dict):
                raise TypeError("initial_records sözlük (dict) tipinde olmalıdır.")
            for key, action in initial_records.items():
                if not isinstance(key, str) or not key.strip():
                    raise ValueError("initial_records anahtarları boş olmayan metin olmalıdır.")
                self.add(action)

    # Saklanan tüm kayıt sözlüklerinin kopyasını döndürür.
    @property
    def records_store(self) -> dict[str, dict[str, object]]:
        return {action_id: dict(payload) for action_id, payload in self._snapshots.items()}

    # Yeni bir müdahale aksiyonunu doğrulayıp depoya ve kayıt anlık görüntülerine ekler.
    def add(self, action: ResponseActionBase) -> ResponseActionBase:
        if not isinstance(action, ResponseActionBase):
            raise TypeError("Depoya yalnızca ResponseActionBase türevleri eklenebilir.")
        if action.action_id in self._actions:
            raise ValueError(f"'{action.action_id}' kimlikli görev zaten mevcut.")
        self._actions[action.action_id] = action
        self._sync_to_dict(action)
        return action

    # Mevcut bir aksiyonu ve kayıt anlık görüntüsünü günceller.
    def update(self, action: ResponseActionBase) -> ResponseActionBase:
        if not isinstance(action, ResponseActionBase):
            raise TypeError("Güncellenecek nesne ResponseActionBase türevi olmalıdır.")
        if action.action_id not in self._actions:
            raise ValueError(f"'{action.action_id}' kimlikli görev bulunamadı.")
        self._actions[action.action_id] = action
        self._sync_to_dict(action)
        return action

    # Belirtilen kimliğe sahip aksiyonu ve kaydını depodan siler.
    def delete(self, action_id: str) -> bool:
        if not isinstance(action_id, str) or not action_id.strip():
            raise ValueError("Silinecek görev için geçerli bir action_id girilmelidir.")
        target_id = action_id.strip()
        if target_id not in self._actions:
            raise ValueError(f"Silinecek görev bulunamadı: {target_id}")
        del self._actions[target_id]
        self._snapshots.pop(target_id, None)
        return True

    # Kimliğine göre aksiyon nesnesini döndürür.
    def get_by_id(self, action_id: str) -> ResponseActionBase:
        if not isinstance(action_id, str) or not action_id.strip():
            raise ValueError("Geçerli bir action_id girilmelidir.")
        target_id = action_id.strip()
        if target_id not in self._actions:
            raise ValueError(f"'{target_id}' kimlikli görev bulunamadı.")
        return self._actions[target_id]

    # Kimliğine göre kayıt sözlüğünün kopyasını döndürür.
    def get_record_by_id(self, action_id: str) -> dict[str, object]:
        if not isinstance(action_id, str) or not action_id.strip():
            raise ValueError("Geçerli bir action_id girilmelidir.")
        target_id = action_id.strip()
        if target_id not in self._snapshots:
            raise ValueError(f"'{target_id}' kimlikli kayıt bulunamadı.")
        return dict(self._snapshots[target_id])

    # Depodaki tüm aksiyon nesnelerinin listesini döndürür.
    def get_all(self) -> list[ResponseActionBase]:
        return list(self._actions.values())

    # Tüm aksiyonları listelemek için get_all metodunu çağırır.
    def list_all(self) -> list[ResponseActionBase]:
        return self.get_all()

    # Tüm aksiyon kayıtlarını sözlük listesi olarak döndürür.
    def get_all_as_dicts(self) -> list[dict[str, object]]:
        return [dict(payload) for payload in self._snapshots.values()]

    # Sorumlu adına göre eşleşen aksiyonları filtreler.
    def filter_by_assignee(self, assignee: str) -> list[ResponseActionBase]:
        if not isinstance(assignee, str) or not assignee.strip():
            raise ValueError("Filtreleme için geçerli bir sorumlu adı girilmelidir.")
        target = assignee.strip().lower()
        return [act for act in self._actions.values() if act.assignee.lower() == target]

    # Durum değerine göre aksiyonları filtreler.
    def filter_by_status(self, status: str) -> list[ResponseActionBase]:
        if not isinstance(status, str) or status not in ResponseActionBase.VALID_STATUSES:
            raise ValueError(f"Geçersiz filtre durumu: {status}")
        return [act for act in self._actions.values() if act.status == status]

    # Olay kimliğine göre ilgili aksiyonları filtreler.
    def filter_by_incident(self, incident_id: str) -> list[ResponseActionBase]:
        if not isinstance(incident_id, str) or not incident_id.strip():
            raise ValueError("Geçerli bir incident_id girilmelidir.")
        target = incident_id.strip()
        return [act for act in self._actions.values() if act.incident_id == target]

    # Gecikmiş aksiyonları filtreleyip döndürür.
    def filter_overdue(self, reference_date: str | None = None) -> list[ResponseActionBase]:
        return [act for act in self._actions.values() if act.is_overdue(reference_date)]

    # Sınıf adına göre aksiyonları filtreler.
    def filter_by_action_type(self, action_type_name: str) -> list[ResponseActionBase]:
        if not isinstance(action_type_name, str) or not action_type_name.strip():
            raise ValueError("Filtreleme için geçerli bir müdahale sınıf adı girilmelidir.")
        target = action_type_name.strip().lower()
        return [
            act for act in self._actions.values()
            if act.__class__.__name__.lower() == target
        ]

    # Depodaki toplam aksiyon sayısını döndürür.
    def count(self) -> int:
        return len(self._actions)

    # Her durum için aksiyon adetlerini içeren sözlüğü döndürür.
    def count_by_status(self) -> dict[str, int]:
        counts = {status: 0 for status in ResponseActionBase.VALID_STATUSES}
        for action in self._actions.values():
            counts[action.status] += 1
        return counts

    # Depodaki tüm aksiyonları ve anlık kayıtları temizler.
    def clear(self) -> None:
        self._actions.clear()
        self._snapshots.clear()

    # Aksiyonun güncel sözlük temsilini anlık kayıt deposuna yazar.
    def _sync_to_dict(self, action: ResponseActionBase) -> None:
        self._snapshots[action.action_id] = action.to_dict()

    # Toplam görev, durum dağılımı ve benzersiz sorumlu/olay sayılarını döndürür.
    def get_summary_metrics(self) -> dict[str, object]:
        return {
            "total_actions": self.count(),
            "by_status": self.count_by_status(),
            "unique_assignees": len({act.assignee for act in self._actions.values()}),
            "unique_incidents": len({act.incident_id for act in self._actions.values()}),
        }