from app.modules.module_4.base import ResponseActionBase
from app.modules.module_4.repository import ResponseRepository


# Tehdidi sınırlandırmak için varlık izolasyonu yapan müdahale sınıfıdır.
class ContainmentAction(ResponseActionBase):
    VALID_ISOLATION_MODES = ("network_quarantine", "account_lock", "vlan_block", "host_shutdown")

    # Sınırlandırma müdahalesini hedef varlık ve izolasyon modu ile başlatır.
    def __init__(
        self,
        action_id: str,
        incident_id: str,
        assignee: str,
        due_date: str,
        target_asset_id: str,
        isolation_mode: str = "network_quarantine",
        requires_approval: bool = True,
        status: str = "assigned",
        priority_level: int = 4,
        notes: list[str] | None = None,
    ) -> None:
        super().__init__(
            action_id=action_id,
            incident_id=incident_id,
            assignee=assignee,
            due_date=due_date,
            status=status,
            priority_level=priority_level,
            notes=notes,
        )
        self.target_asset_id = target_asset_id
        self.isolation_mode = isolation_mode
        self.requires_approval = requires_approval
        self._is_asset_isolated = False

    # İzole edilecek varlığın kimliğini döndürür.
    @property
    def target_asset_id(self) -> str:
        return self._target_asset_id

    # İzole edilecek varlığın kimliğini doğrulayarak atar.
    @target_asset_id.setter
    def target_asset_id(self, value: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("target_asset_id boş olamaz.")
        cleaned = value.strip()
        if not self.validate_identifier(cleaned, "AST"):
            raise ValueError("target_asset_id 'AST-' ön eki ile başlamalıdır.")
        self._target_asset_id = cleaned

    # Uygulanan izolasyon yöntemini döndürür.
    @property
    def isolation_mode(self) -> str:
        return self._isolation_mode

    # Uygulanan izolasyon yöntemini geçerli seçeneklere göre atar.
    @isolation_mode.setter
    def isolation_mode(self, value: str) -> None:
        if value not in self.VALID_ISOLATION_MODES:
            raise ValueError(f"Geçersiz izolasyon modu: {value}")
        self._isolation_mode = value

    # Onay gereksinimi bilgisini döndürür.
    @property
    def requires_approval(self) -> bool:
        return self._requires_approval

    # Onay gereksinimi bilgisini mantıksal değer olarak atar.
    @requires_approval.setter
    def requires_approval(self, value: bool) -> None:
        if not isinstance(value, bool):
            raise ValueError("requires_approval bool tipinde olmalıdır.")
        self._requires_approval = value

    # Varlığın izolasyon durumunu döndürür.
    @property
    def is_asset_isolated(self) -> bool:
        return self._is_asset_isolated

    # Sınırlandırma ve izolasyon işlemini yürütür.
    def execute_response(self) -> dict[str, object]:
        if self.status == "assigned":
            self.status = "in_progress"
        self._is_asset_isolated = True
        self.status = "completed"
        self.add_note(f"{self._target_asset_id} varlığı '{self._isolation_mode}' modu ile izole edildi.")
        return {
            "action_id": self.action_id,
            "phase": "containment",
            "target_asset_id": self._target_asset_id,
            "isolation_mode": self._isolation_mode,
            "isolated": self._is_asset_isolated,
            "status": self.status,
        }

    # İzolasyon modu ve onay durumuna göre efor puanını hesaplar.
    def calculate_effort_score(self) -> float:
        mode_weights = {
            "network_quarantine": 2.5,
            "account_lock": 1.5,
            "vlan_block": 3.0,
            "host_shutdown": 3.5,
        }
        base_score = mode_weights[self._isolation_mode] * (1.0 + self.priority_level * 0.2)
        if self._requires_approval:
            base_score += 0.75
        return round(base_score, 2)

    # Sınırlandırma adımı için uygulama yönergesi oluşturur.
    def generate_playbook_step(self) -> str:
        approval_text = "Yönetici onayı alınarak" if self._requires_approval else "Otomatik kural ile"
        return (
            f"[SINIRLANDIRMA] {approval_text} '{self._target_asset_id}' varlığı üzerinde "
            f"'{self._isolation_mode}' izolasyonunu uygula ve erişim kesintisini doğrula."
        )

    # Alt sınıf niteliklerini de içeren sözlük çıktısı üretir.
    def to_dict(self) -> dict[str, object]:
        data = super().to_dict()
        data.update(
            {
                "target_asset_id": self._target_asset_id,
                "isolation_mode": self._isolation_mode,
                "requires_approval": self._requires_approval,
                "is_asset_isolated": self._is_asset_isolated,
            }
        )
        return data


# Tehdit unsurlarını sistemden tamamen temizleyen müdahale sınıfıdır.
class EradicationAction(ResponseActionBase):
    VALID_CLEANUP_METHODS = ("malware_removal", "patch_deployment", "credential_reset", "artifact_wipe")

    # Temizleme müdahalesini temizleme yöntemi ve etkilenen bileşenlerle başlatır.
    def __init__(
        self,
        action_id: str,
        incident_id: str,
        assignee: str,
        due_date: str,
        cleanup_method: str,
        affected_components: list[str],
        verification_scan: bool = True,
        status: str = "assigned",
        priority_level: int = 4,
        notes: list[str] | None = None,
    ) -> None:
        super().__init__(
            action_id=action_id,
            incident_id=incident_id,
            assignee=assignee,
            due_date=due_date,
            status=status,
            priority_level=priority_level,
            notes=notes,
        )
        self.cleanup_method = cleanup_method
        self.affected_components = affected_components
        self.verification_scan = verification_scan
        self._threat_eliminated = False

    # Kullanılan temizleme yöntemini döndürür.
    @property
    def cleanup_method(self) -> str:
        return self._cleanup_method

    # Kullanılan temizleme yöntemini doğrulayarak atar.
    @cleanup_method.setter
    def cleanup_method(self, value: str) -> None:
        if value not in self.VALID_CLEANUP_METHODS:
            raise ValueError(f"Geçersiz temizleme yöntemi: {value}")
        self._cleanup_method = value

    # Etkilenen bileşen listesinin kopyasını döndürür.
    @property
    def affected_components(self) -> list[str]:
        return list(self._affected_components)

    # Etkilenen bileşen listesini boş olmayacak şekilde doğrulayarak atar.
    @affected_components.setter
    def affected_components(self, value: list[str]) -> None:
        if not isinstance(value, list) or not value:
            raise ValueError("affected_components en az 1 bileşen içeren liste olmalıdır.")
        cleaned: list[str] = []
        for item in value:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("Bileşen adları boş olmayan metinler olmalıdır.")
            comp = item.strip()
            if comp not in cleaned:
                cleaned.append(comp)
        self._affected_components = cleaned

    # Doğrulama taraması yapılıp yapılmayacağını döndürür.
    @property
    def verification_scan(self) -> bool:
        return self._verification_scan

    # Doğrulama taraması bayrağını mantıksal değer olarak atar.
    @verification_scan.setter
    def verification_scan(self, value: bool) -> None:
        if not isinstance(value, bool):
            raise ValueError("verification_scan bool tipinde olmalıdır.")
        self._verification_scan = value

    # Tehdidin tamamen temizlenip temizlenmediğini döndürür.
    @property
    def threat_eliminated(self) -> bool:
        return self._threat_eliminated

    # Kök neden temizleme işlemini yürütür ve doğrular.
    def execute_response(self) -> dict[str, object]:
        if self.status == "assigned":
            self.status = "in_progress"
        self._threat_eliminated = True
        self.status = "completed"
        comp_str = ", ".join(self._affected_components)
        self.add_note(f"'{self._cleanup_method}' yöntemiyle [{comp_str}] bileşenleri temizlendi.")
        return {
            "action_id": self.action_id,
            "phase": "eradication",
            "cleanup_method": self._cleanup_method,
            "components_cleaned": len(self._affected_components),
            "verification_scan": self._verification_scan,
            "threat_eliminated": self._threat_eliminated,
            "status": self.status,
        }

    # Temizleme yöntemi ve bileşen sayısına göre efor puanını hesaplar.
    def calculate_effort_score(self) -> float:
        method_weights = {
            "malware_removal": 3.2,
            "patch_deployment": 2.8,
            "credential_reset": 2.0,
            "artifact_wipe": 3.6,
        }
        component_factor = len(self._affected_components) * 0.65
        scan_bonus = 1.0 if self._verification_scan else 0.0
        total = method_weights[self._cleanup_method] + component_factor + scan_bonus + (self.priority_level * 0.25)
        return round(total, 2)

    # Kök neden temizleme adımı için uygulama yönergesi oluşturur.
    def generate_playbook_step(self) -> str:
        scan_note = "ardından bütünlük taraması çalıştır" if self._verification_scan else "kayıtları arşivle"
        return (
            f"[TEMİZLEME] {', '.join(self._affected_components)} üzerinde "
            f"'{self._cleanup_method}' işlemini uygula ve {scan_note}."
        )

    # Alt sınıf niteliklerini de içeren sözlük çıktısı üretir.
    def to_dict(self) -> dict[str, object]:
        data = super().to_dict()
        data.update(
            {
                "cleanup_method": self._cleanup_method,
                "affected_components": list(self._affected_components),
                "verification_scan": self._verification_scan,
                "threat_eliminated": self._threat_eliminated,
            }
        )
        return data


# Sistemleri yedekten geri döndürerek normal operasyona alan müdahale sınıfıdır.
class RecoveryAction(ResponseActionBase):
    VALID_VALIDATION_LEVELS = ("basic", "service_health", "full_regression")

    # Kurtarma müdahalesini geri dönüş noktası ve doğrulama seviyesi ile başlatır.
    def __init__(
        self,
        action_id: str,
        incident_id: str,
        assignee: str,
        due_date: str,
        restore_point: str,
        target_service: str,
        validation_level: str = "service_health",
        status: str = "assigned",
        priority_level: int = 3,
        notes: list[str] | None = None,
    ) -> None:
        super().__init__(
            action_id=action_id,
            incident_id=incident_id,
            assignee=assignee,
            due_date=due_date,
            status=status,
            priority_level=priority_level,
            notes=notes,
        )
        self.restore_point = restore_point
        self.target_service = target_service
        self.validation_level = validation_level
        self._service_restored = False

    # Kullanılacak yedek geri dönüş noktasını döndürür.
    @property
    def restore_point(self) -> str:
        return self._restore_point

    # Geri dönüş noktası bilgisini doğrulayarak atar.
    @restore_point.setter
    def restore_point(self, value: str) -> None:
        if not isinstance(value, str) or len(value.strip()) < 4:
            raise ValueError("restore_point en az 4 karakterli geçerli bir yedek etiketi olmalıdır.")
        self._restore_point = value.strip()

    # Kurtarılacak hedef servis adını döndürür.
    @property
    def target_service(self) -> str:
        return self._target_service

    # Kurtarılacak hedef servis adını doğrulayarak atar.
    @target_service.setter
    def target_service(self, value: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("target_service boş olamaz.")
        self._target_service = value.strip()

    # Kurtarma sonrası doğrulama seviyesini döndürür.
    @property
    def validation_level(self) -> str:
        return self._validation_level

    # Kurtarma sonrası doğrulama seviyesini geçerli seçeneklere göre atar.
    @validation_level.setter
    def validation_level(self, value: str) -> None:
        if value not in self.VALID_VALIDATION_LEVELS:
            raise ValueError(f"Geçersiz doğrulama seviyesi: {value}")
        self._validation_level = value

    # Servisin başarıyla ayağa kaldırılıp kaldırılmadığını döndürür.
    @property
    def service_restored(self) -> bool:
        return self._service_restored

    # Sistem kurtarma ve servis doğrulama işlemini yürütür.
    def execute_response(self) -> dict[str, object]:
        if self.status == "assigned":
            self.status = "in_progress"
        self._service_restored = True
        self.status = "completed"
        self.add_note(
            f"'{self._target_service}' servisi '{self._restore_point}' noktasından geri yüklendi."
        )
        return {
            "action_id": self.action_id,
            "phase": "recovery",
            "target_service": self._target_service,
            "restore_point": self._restore_point,
            "validation_level": self._validation_level,
            "service_restored": self._service_restored,
            "status": self.status,
        }

    # Doğrulama derinliği ve önceliğe göre kurtarma efor puanını hesaplar.
    def calculate_effort_score(self) -> float:
        level_weights = {
            "basic": 1.8,
            "service_health": 2.7,
            "full_regression": 4.0,
        }
        total = level_weights[self._validation_level] + (self.priority_level * 0.3)
        return round(total, 2)

    # Kurtarma adımı için uygulama yönergesi oluşturur.
    def generate_playbook_step(self) -> str:
        return (
            f"[KURTARMA] '{self._target_service}' servisini '{self._restore_point}' "
            f"yedeğinden geri yükle ve '{self._validation_level}' testlerini tamamla."
        )

    # Alt sınıf niteliklerini de içeren sözlük çıktısı üretir.
    def to_dict(self) -> dict[str, object]:
        data = super().to_dict()
        data.update(
            {
                "restore_point": self._restore_point,
                "target_service": self._target_service,
                "validation_level": self._validation_level,
                "service_restored": self._service_restored,
            }
        )
        return data


# Müdahale iş kurallarını, iş yükü analizini ve raporlamayı yöneten servis sınıfıdır.
class ResponseService:
    MAX_ACTIVE_TASKS_PER_ASSIGNEE = 5

    # Servis katmanını depo bağımlılığı ve dış modül doğrulama kayıtlarıyla başlatır.
    def __init__(
        self,
        repository: ResponseRepository | None = None,
        valid_incident_ids: list[str] | None = None,
        valid_asset_ids: list[str] | None = None,
    ) -> None:
        self._repository = repository if repository is not None else ResponseRepository()
        self._valid_incident_ids = set(valid_incident_ids) if valid_incident_ids is not None else None
        self._valid_asset_ids = set(valid_asset_ids) if valid_asset_ids is not None else None

    # Servisin kullandığı depo nesnesini döndürür.
    @property
    def repository(self) -> ResponseRepository:
        return self._repository

    # Olay kimliğinin dış olay kaydıyla uyumluluğunu doğrular.
    def _validate_incident_reference(self, incident_id: str) -> None:
        if self._valid_incident_ids is not None and incident_id not in self._valid_incident_ids:
            raise ValueError(f"Sistemde kayıtlı olmayan olay kimliği: {incident_id}")

    # Varlık kimliğinin dış envanter kaydıyla uyumluluğunu doğrular.
    def _validate_asset_reference(self, asset_id: str) -> None:
        if self._valid_asset_ids is not None and asset_id not in self._valid_asset_ids:
            raise ValueError(f"Sistemde kayıtlı olmayan varlık kimliği: {asset_id}")

    # Yeni bir sınırlandırma görevi oluşturup depoya kaydeder.
    def create_containment_action(
        self,
        action_id: str,
        incident_id: str,
        assignee: str,
        due_date: str,
        target_asset_id: str,
        isolation_mode: str = "network_quarantine",
        requires_approval: bool = True,
        priority_level: int = 4,
    ) -> ContainmentAction:
        self._validate_incident_reference(incident_id)
        self._validate_asset_reference(target_asset_id)
        self._ensure_assignee_capacity(assignee)
        action = ContainmentAction(
            action_id=action_id,
            incident_id=incident_id,
            assignee=assignee,
            due_date=due_date,
            target_asset_id=target_asset_id,
            isolation_mode=isolation_mode,
            requires_approval=requires_approval,
            priority_level=priority_level,
        )
        self._repository.add(action)
        return action

    # Yeni bir kök neden temizleme görevi oluşturup depoya kaydeder.
    def create_eradication_action(
        self,
        action_id: str,
        incident_id: str,
        assignee: str,
        due_date: str,
        cleanup_method: str,
        affected_components: list[str],
        verification_scan: bool = True,
        priority_level: int = 4,
    ) -> EradicationAction:
        self._validate_incident_reference(incident_id)
        self._ensure_assignee_capacity(assignee)
        action = EradicationAction(
            action_id=action_id,
            incident_id=incident_id,
            assignee=assignee,
            due_date=due_date,
            cleanup_method=cleanup_method,
            affected_components=affected_components,
            verification_scan=verification_scan,
            priority_level=priority_level,
        )
        self._repository.add(action)
        return action

    # Yeni bir sistem kurtarma görevi oluşturup depoya kaydeder.
    def create_recovery_action(
        self,
        action_id: str,
        incident_id: str,
        assignee: str,
        due_date: str,
        restore_point: str,
        target_service: str,
        validation_level: str = "service_health",
        priority_level: int = 3,
    ) -> RecoveryAction:
        self._validate_incident_reference(incident_id)
        self._ensure_assignee_capacity(assignee)
        action = RecoveryAction(
            action_id=action_id,
            incident_id=incident_id,
            assignee=assignee,
            due_date=due_date,
            restore_point=restore_point,
            target_service=target_service,
            validation_level=validation_level,
            priority_level=priority_level,
        )
        self._repository.add(action)
        return action

    # Mevcut bir müdahale görevini yeni bir sorumluya yeniden atar.
    def assign_action(self, action_id: str, new_assignee: str, note: str | None = None) -> ResponseActionBase:
        action = self._repository.get_by_id(action_id)
        if action.status in ("completed", "failed"):
            raise ValueError("Tamamlanmış veya başarısız olmuş görev yeniden atanamaz.")
        if action.assignee.lower() != new_assignee.strip().lower():
            self._ensure_assignee_capacity(new_assignee)
        old_assignee = action.assignee
        action.assignee = new_assignee
        reason = f" ({note.strip()})" if note and note.strip() else ""
        action.add_note(f"Görev sorumlusu '{old_assignee}' -> '{action.assignee}' olarak güncellendi{reason}.")
        self._repository.update(action)
        return action

    # Müdahale görevinin durumunu günceller ve operasyonel not ekler.
    def update_action_status(
        self, action_id: str, new_status: str, note: str | None = None
    ) -> ResponseActionBase:
        action = self._repository.get_by_id(action_id)
        previous_status = action.status
        action.status = new_status
        detail = f" Not: {note.strip()}" if note and note.strip() else ""
        action.add_note(f"Durum '{previous_status}' -> '{new_status}' olarak değiştirildi.{detail}")
        self._repository.update(action)
        return action

    # Belirtilen görevin execute_response adımını çok biçimli olarak çalıştırır.
    def execute_action(self, action_id: str) -> dict[str, object]:
        action = self._repository.get_by_id(action_id)
        result = action.execute_response()
        self._repository.update(action)
        return result

    # Teslim tarihi geçmiş görevleri öncelik sırasına göre listeler.
    def list_overdue_actions(self, reference_date: str | None = None) -> list[ResponseActionBase]:
        overdue_list = self._repository.filter_overdue(reference_date)
        return sorted(overdue_list, key=lambda act: (-act.priority_level, act.due_date))

    # Sorumlu personelin aktif görev sayısı ve efor puanına göre iş yükünü hesaplar.
    def calculate_assignee_workload(self, assignee: str) -> dict[str, object]:
        tasks = self._repository.filter_by_assignee(assignee)
        active_tasks = [t for t in tasks if t.status in ("assigned", "in_progress")]
        completed_tasks = [t for t in tasks if t.status == "completed"]
        failed_tasks = [t for t in tasks if t.status == "failed"]
        active_effort = round(sum(t.calculate_effort_score() for t in active_tasks), 2)
        total_effort = round(sum(t.calculate_effort_score() for t in tasks), 2)
        load_ratio = round((len(active_tasks) / self.MAX_ACTIVE_TASKS_PER_ASSIGNEE) * 100, 1)
        return {
            "assignee": assignee.strip(),
            "total_tasks": len(tasks),
            "active_tasks": len(active_tasks),
            "completed_tasks": len(completed_tasks),
            "failed_tasks": len(failed_tasks),
            "active_effort_score": active_effort,
            "total_effort_score": total_effort,
            "capacity_usage_percent": load_ratio,
        }

    # Bir güvenlik olayına ait tüm müdahale adımlarını analiz ederek rapor üretir.
    def generate_incident_response_report(
        self, incident_id: str, reference_date: str | None = None
    ) -> dict[str, object]:
        actions = self._repository.filter_by_incident(incident_id)
        if not actions:
            raise ValueError(f"'{incident_id}' olayına ait müdahale görevi bulunamadı.")
        total = len(actions)
        completed = sum(1 for a in actions if a.status == "completed")
        failed = sum(1 for a in actions if a.status == "failed")
        overdue = sum(1 for a in actions if a.is_overdue(reference_date))
        total_effort = round(sum(a.calculate_effort_score() for a in actions), 2)
        completion_rate = round((completed / total) * 100, 2)
        isolated_assets = [
            a.target_asset_id
            for a in actions
            if isinstance(a, ContainmentAction) and a.is_asset_isolated
        ]
        can_close_incident = (completed == total) and (failed == 0) and (total > 0)
        playbook_steps = [a.generate_playbook_step() for a in actions]
        return {
            "incident_id": incident_id,
            "total_actions": total,
            "completed_actions": completed,
            "failed_actions": failed,
            "overdue_actions": overdue,
            "completion_rate": completion_rate,
            "total_effort_score": total_effort,
            "can_close_incident": can_close_incident,
            "isolated_assets": isolated_assets,
            "playbook_steps": playbook_steps,
        }

    # Bir olayın kapatılmaya uygun olup olmadığını ve izole edilen varlıkları döndürür.
    def evaluate_incident_closure_readiness(self, incident_id: str) -> dict[str, object]:
        report = self.generate_incident_response_report(incident_id)
        return {
            "incident_id": incident_id,
            "ready_to_close": report["can_close_incident"],
            "isolated_assets": report["isolated_assets"],
            "remaining_tasks": report["total_actions"] - report["completed_actions"],
        }

    # Sorumlunun aktif görev limitini aşıp aşmadığını kontrol eder.
    def _ensure_assignee_capacity(self, assignee: str) -> None:
        if not isinstance(assignee, str) or len(assignee.strip()) < 3:
            raise ValueError("Geçerli bir sorumlu adı girilmelidir.")
        existing = self._repository.filter_by_assignee(assignee)
        active_count = sum(1 for act in existing if act.status in ("assigned", "in_progress"))
        if active_count >= self.MAX_ACTIVE_TASKS_PER_ASSIGNEE:
            raise ValueError(
                f"'{assignee}' sorumlusu maksimum aktif görev kapasitesine ({self.MAX_ACTIVE_TASKS_PER_ASSIGNEE}) ulaştı."
            )
