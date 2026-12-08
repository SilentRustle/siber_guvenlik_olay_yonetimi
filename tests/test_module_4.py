import unittest

from app.modules.module_4 import (
    ContainmentAction,
    EradicationAction,
    RecoveryAction,
    ResponseActionBase,
    ResponseRepository,
    ResponseService,
)
from app.modules.module_4.demo import run_module_4_demo


# ResponseActionBase sınıfının soyut yapısını ve temel doğrulama/durum davranışlarını test eder.
class TestResponseActionBase(unittest.TestCase):
    # ResponseActionBase sınıfının doğrudan örneklenemeyeceğini doğrular.
    def test_base_is_abstract(self) -> None:
        with self.assertRaises(TypeError):
            ResponseActionBase(
                action_id="ACT-001",
                incident_id="INC-001",
                assignee="Ali Veli",
                due_date="2026-12-20",
            )

    # Tarih formatı ve tanımlayıcı doğrulama kurallarını test eder.
    def test_base_date_and_identifier_validations(self) -> None:
        self.assertIs(ResponseActionBase.validate_date_format("2026-12-03"), True)
        self.assertIs(ResponseActionBase.validate_date_format("2024-02-29"), True)
        self.assertIs(ResponseActionBase.validate_date_format("2026-2-3"), False)
        self.assertIs(ResponseActionBase.validate_date_format("2026-02-30"), False)
        self.assertIs(ResponseActionBase.validate_date_format("2026/12/03"), False)
        self.assertIs(ResponseActionBase.validate_date_format(""), False)
        self.assertIs(ResponseActionBase.validate_date_format(None), False)
        self.assertIs(ResponseActionBase.validate_identifier("ACT-101", "ACT"), True)
        self.assertIs(ResponseActionBase.validate_identifier("INC-2026_01-A", "INC"), True)
        self.assertIs(ResponseActionBase.validate_identifier("AST-1", "AST"), False)
        self.assertIs(ResponseActionBase.validate_identifier("ACT-Türkçe", "ACT"), False)
        self.assertIs(ResponseActionBase.validate_identifier("WRONG-101", "ACT"), False)
        self.assertIs(ResponseActionBase.validate_identifier("", "ACT"), False)
        self.assertIs(ResponseActionBase.validate_identifier("ACT-101", ""), False)

    # Desteklenen durum yardımcılarını ve savunmacı kopya davranışını test eder.
    def test_base_status_helpers_and_defensive_copies(self) -> None:
        supported = ResponseActionBase.get_supported_statuses()
        self.assertEqual(supported, ["assigned", "in_progress", "completed", "failed"])
        supported.append("extra")
        self.assertEqual(ResponseActionBase.get_supported_statuses(), [
            "assigned",
            "in_progress",
            "completed",
            "failed",
        ])
        self.assertEqual(
            ResponseActionBase.get_allowed_next_statuses("assigned"), ["in_progress", "failed"]
        )
        self.assertEqual(
            ResponseActionBase.get_allowed_next_statuses("in_progress"), ["completed", "failed"]
        )
        self.assertEqual(ResponseActionBase.get_allowed_next_statuses("completed"), [])
        self.assertEqual(ResponseActionBase.get_allowed_next_statuses("failed"), ["assigned"])
        with self.assertRaises(ValueError):
            ResponseActionBase.get_allowed_next_statuses("invalid_status")

    # Temel alanların geçersiz değerlerinde ValueError fırlatıldığını doğrular.
    def test_base_field_validation_errors(self) -> None:
        base_kwargs = {
            "action_id": "ACT-700",
            "incident_id": "INC-700",
            "assignee": "Valid User",
            "due_date": "2026-12-20",
            "target_asset_id": "AST-700",
        }
        for bad_id in ["", "   ", "NO-PREFIX", "ACT-1", None, 123]:
            with self.assertRaises(ValueError):
                ContainmentAction(**dict(base_kwargs, action_id=bad_id))
        for bad_inc in ["", "   ", "BAD-INC", "INC-1", None, 123]:
            with self.assertRaises(ValueError):
                ContainmentAction(**dict(base_kwargs, incident_id=bad_inc))
        for bad_assignee in ["", "  ", "ab", None, 123]:
            with self.assertRaises(ValueError):
                ContainmentAction(**dict(base_kwargs, assignee=bad_assignee))
        for bad_date in ["", "2026-13-01", "2026-02-30", "12-12-2026", None, 20261220]:
            with self.assertRaises(ValueError):
                ContainmentAction(**dict(base_kwargs, due_date=bad_date))
        for bad_prio in [0, -1, 6, True, False, 2.5, "3", None]:
            with self.assertRaises(ValueError):
                ContainmentAction(**dict(base_kwargs, priority_level=bad_prio))
        for bad_status in ["", "pending", "ASSIGNED", None, 1]:
            with self.assertRaises(ValueError):
                ContainmentAction(**dict(base_kwargs, status=bad_status))

    # Durum geçişlerini, not ekleme davranışını ve son tarih hesaplamalarını test eder.
    def test_status_transitions_notes_and_deadlines(self) -> None:
        act = ContainmentAction(
            action_id="ACT-601",
            incident_id="INC-2026-60",
            assignee="Burak Yildiz",
            due_date="2026-12-10",
            target_asset_id="AST-DB-09",
        )
        self.assertEqual(act.status, "assigned")
        self.assertIsNone(act.completed_at)
        self.assertEqual(act.days_remaining("2026-12-10"), 0)
        self.assertEqual(act.days_remaining("2026-12-07"), 3)
        self.assertEqual(act.days_remaining("2026-12-15"), -5)
        self.assertIs(act.is_overdue("2026-12-10"), False)
        self.assertIs(act.is_overdue("2026-12-11"), True)
        with self.assertRaises(ValueError):
            act.is_overdue("bad-date")
        with self.assertRaises(ValueError):
            act.days_remaining("bad-date")
        act.status = "in_progress"
        self.assertEqual(act.status, "in_progress")
        self.assertIsNone(act.completed_at)
        act.status = "completed"
        self.assertEqual(act.status, "completed")
        self.assertIsNotNone(act.completed_at)
        self.assertIs(act.is_overdue("2026-12-20"), False)
        with self.assertRaises(ValueError):
            act.status = "in_progress"
        act.add_note("Ilk not")
        notes_ref = act.notes
        notes_ref.append("Dis not")
        self.assertEqual(len(act.notes), 1)
        self.assertIn("Ilk not", act.notes[0])
        for bad_note in ["", "   ", None, 123]:
            with self.assertRaises(ValueError):
                act.add_note(bad_note)


# ContainmentAction sınıfının yaşam döngüsünü, modlarını ve doğrulama kurallarını test eder.
class TestContainmentAction(unittest.TestCase):
    # Sınırlandırma aksiyonunun yürütülmesini, efor hesabını ve izolasyon modlarını test eder.
    def test_containment_action_lifecycle_and_modes(self) -> None:
        action = ContainmentAction(
            action_id="  ACT-101  ",
            incident_id="  INC-2026-01  ",
            assignee="  Ahmet Yılmaz  ",
            due_date="  2026-12-01  ",
            target_asset_id="  AST-SRV-01  ",
            isolation_mode="network_quarantine",
            requires_approval=True,
            priority_level=4,
        )
        self.assertEqual(action.action_id, "ACT-101")
        self.assertEqual(action.incident_id, "INC-2026-01")
        self.assertEqual(action.assignee, "Ahmet Yılmaz")
        self.assertEqual(action.due_date, "2026-12-01")
        self.assertEqual(action.target_asset_id, "AST-SRV-01")
        self.assertIs(action.is_asset_isolated, False)
        self.assertEqual(action.calculate_effort_score(), 5.25)
        self.assertIn("[SINIRLANDIRMA]", action.generate_playbook_step())
        self.assertIn("Yönetici onayı alınarak", action.generate_playbook_step())
        self.assertIn("[ContainmentAction]", str(action))
        result = action.execute_response()
        self.assertEqual(result["action_id"], "ACT-101")
        self.assertEqual(result["phase"], "containment")
        self.assertEqual(result["target_asset_id"], "AST-SRV-01")
        self.assertEqual(result["isolation_mode"], "network_quarantine")
        self.assertIs(result["isolated"], True)
        self.assertEqual(result["status"], "completed")
        self.assertIs(action.is_asset_isolated, True)
        snapshot = action.to_dict()
        self.assertEqual(snapshot["action_type"], "ContainmentAction")
        self.assertIs(snapshot["is_asset_isolated"], True)
        self.assertEqual(snapshot["estimated_effort"], 5.25)
        for mode in ContainmentAction.VALID_ISOLATION_MODES:
            item = ContainmentAction(
                action_id="ACT-105",
                incident_id="INC-2026-01",
                assignee="Ahmet Yılmaz",
                due_date="2026-12-20",
                target_asset_id="AST-SRV-05",
                isolation_mode=mode,
                requires_approval=False,
                priority_level=2,
            )
            self.assertEqual(item.isolation_mode, mode)
            self.assertGreater(item.calculate_effort_score(), 0)
            self.assertIn("Otomatik kural ile", item.generate_playbook_step())

    # Sınırlandırma aksiyonundaki geçersiz atamaların ValueError ürettiğini doğrular.
    def test_containment_invalid_assignments(self) -> None:
        action = ContainmentAction(
            action_id="ACT-110",
            incident_id="INC-2026-01",
            assignee="Ahmet Yılmaz",
            due_date="2026-12-10",
            target_asset_id="AST-SRV-10",
        )
        for bad_asset in ["", "   ", "INVALID-01", "AST-1", 123, None]:
            with self.assertRaises(ValueError):
                action.target_asset_id = bad_asset
        for bad_mode in ["", "unknown", "NETWORK_QUARANTINE", None, 10]:
            with self.assertRaises(ValueError):
                action.isolation_mode = bad_mode
        for bad_flag in ["true", "false", 1, 0, None, []]:
            with self.assertRaises(ValueError):
                action.requires_approval = bad_flag


# EradicationAction sınıfının yaşam döngüsünü, temizleme yöntemlerini ve doğrulamalarını test eder.
class TestEradicationAction(unittest.TestCase):
    # Yok etme aksiyonunun bileşen temizliğini, efor hesabını ve yürütülmesini test eder.
    def test_eradication_action_lifecycle_and_methods(self) -> None:
        action = EradicationAction(
            action_id="ACT-201",
            incident_id="INC-2026-02",
            assignee="Zeynep Kaya",
            due_date="2026-12-15",
            cleanup_method="malware_removal",
            affected_components=[" auth-svc ", "auth-svc", "worker-node"],
            verification_scan=True,
            priority_level=4,
        )
        self.assertEqual(action.affected_components, ["auth-svc", "worker-node"])
        self.assertIs(action.threat_eliminated, False)
        self.assertEqual(action.calculate_effort_score(), 6.5)
        self.assertIn("[TEMİZLEME]", action.generate_playbook_step())
        self.assertIn("bütünlük taraması", action.generate_playbook_step())
        comps_copy = action.affected_components
        comps_copy.append("injected")
        self.assertEqual(action.affected_components, ["auth-svc", "worker-node"])
        result = action.execute_response()
        self.assertEqual(result["action_id"], "ACT-201")
        self.assertEqual(result["phase"], "eradication")
        self.assertEqual(result["cleanup_method"], "malware_removal")
        self.assertEqual(result["components_cleaned"], 2)
        self.assertIs(result["verification_scan"], True)
        self.assertIs(result["threat_eliminated"], True)
        self.assertEqual(result["status"], "completed")
        self.assertIs(action.threat_eliminated, True)
        snapshot = action.to_dict()
        self.assertEqual(snapshot["action_type"], "EradicationAction")
        self.assertIs(snapshot["threat_eliminated"], True)
        for method in EradicationAction.VALID_CLEANUP_METHODS:
            item = EradicationAction(
                action_id="ACT-205",
                incident_id="INC-2026-02",
                assignee="Zeynep Kaya",
                due_date="2026-12-20",
                cleanup_method=method,
                affected_components=["svc-1"],
                verification_scan=False,
                priority_level=2,
            )
            self.assertEqual(item.cleanup_method, method)
            self.assertIn("kayıtları arşivle", item.generate_playbook_step())

    # Yok etme aksiyonundaki geçersiz atamaların ValueError ürettiğini doğrular.
    def test_eradication_invalid_assignments(self) -> None:
        action = EradicationAction(
            action_id="ACT-210",
            incident_id="INC-2026-02",
            assignee="Zeynep Kaya",
            due_date="2026-12-15",
            cleanup_method="credential_reset",
            affected_components=["iam-service"],
        )
        for bad_method in ["", "wipe_all", "CREDENTIAL_RESET", None, 99]:
            with self.assertRaises(ValueError):
                action.cleanup_method = bad_method
        for bad_comps in [[], "not_list", None, 123, ["   "], ["ok", ""], ["ok", 5]]:
            with self.assertRaises(ValueError):
                action.affected_components = bad_comps
        for bad_scan in ["yes", 1, 0, None]:
            with self.assertRaises(ValueError):
                action.verification_scan = bad_scan


# RecoveryAction sınıfının yaşam döngüsünü, doğrulama seviyelerini ve hatalı atamalarını test eder.
class TestRecoveryAction(unittest.TestCase):
    # Kurtarma aksiyonunun geri yükleme yürütmesini, efor hesabını ve seviyelerini test eder.
    def test_recovery_action_lifecycle_and_levels(self) -> None:
        action = RecoveryAction(
            action_id="ACT-301",
            incident_id="INC-2026-03",
            assignee="Mehmet Demir",
            due_date="2026-12-10",
            restore_point="SNAP-2026-12-01",
            target_service="billing-api",
            validation_level="full_regression",
            priority_level=3,
        )
        self.assertIs(action.service_restored, False)
        self.assertEqual(action.calculate_effort_score(), 4.9)
        self.assertIn("[KURTARMA]", action.generate_playbook_step())
        self.assertIn("billing-api", action.generate_playbook_step())
        result = action.execute_response()
        self.assertEqual(result["action_id"], "ACT-301")
        self.assertEqual(result["phase"], "recovery")
        self.assertEqual(result["target_service"], "billing-api")
        self.assertEqual(result["restore_point"], "SNAP-2026-12-01")
        self.assertEqual(result["validation_level"], "full_regression")
        self.assertIs(result["service_restored"], True)
        self.assertEqual(result["status"], "completed")
        self.assertIs(action.service_restored, True)
        snapshot = action.to_dict()
        self.assertEqual(snapshot["action_type"], "RecoveryAction")
        self.assertIs(snapshot["service_restored"], True)
        for level in RecoveryAction.VALID_VALIDATION_LEVELS:
            item = RecoveryAction(
                action_id="ACT-305",
                incident_id="INC-2026-03",
                assignee="Mehmet Demir",
                due_date="2026-12-15",
                restore_point="SNAP-2026-12-05",
                target_service="auth-api",
                validation_level=level,
                priority_level=2,
            )
            self.assertEqual(item.validation_level, level)
            self.assertGreater(item.calculate_effort_score(), 0)

    # Kurtarma aksiyonundaki geçersiz atamaların ValueError ürettiğini doğrular.
    def test_recovery_invalid_assignments(self) -> None:
        action = RecoveryAction(
            action_id="ACT-310",
            incident_id="INC-2026-03",
            assignee="Mehmet Demir",
            due_date="2026-12-10",
            restore_point="SNAP-VALID",
            target_service="order-api",
        )
        for bad_snap in ["", "   ", "ab", None, 123]:
            with self.assertRaises(ValueError):
                action.restore_point = bad_snap
        for bad_svc in ["", "   ", None, 404]:
            with self.assertRaises(ValueError):
                action.target_service = bad_svc
        for bad_lvl in ["", "smoke", "FULL_REGRESSION", None, 12]:
            with self.assertRaises(ValueError):
                action.validation_level = bad_lvl


# ResponseRepository sınıfının CRUD, filtreleme, anlık görüntü ve metrik işlemlerini test eder.
class TestResponseRepository(unittest.TestCase):
    # Depo ekleme, güncelleme, silme, filtreleme, kopya izolasyonu ve metrikleri test eder.
    def test_repository_crud_filtering_snapshots_and_metrics(self) -> None:
        repo = ResponseRepository()
        a1 = ContainmentAction(
            action_id="ACT-401",
            incident_id="INC-10",
            assignee="Deniz Arslan",
            due_date="2026-11-20",
            target_asset_id="AST-DB-01",
        )
        a2 = RecoveryAction(
            action_id="ACT-402",
            incident_id="INC-10",
            assignee="Deniz Arslan",
            due_date="2026-12-20",
            restore_point="SNAP-10",
            target_service="auth-api",
        )
        repo.add(a1)
        repo.add(a2)
        self.assertEqual(repo.count(), 2)
        self.assertEqual(len(repo.get_all()), 2)
        self.assertEqual(len(repo.list_all()), 2)
        self.assertEqual(len(repo.get_all_as_dicts()), 2)
        self.assertEqual(len(repo.filter_by_assignee("DENIZ ARSLAN")), 2)
        self.assertEqual(len(repo.filter_by_incident("INC-10")), 2)
        self.assertEqual(len(repo.filter_by_action_type("ContainmentAction")), 1)
        self.assertEqual(len(repo.filter_by_status("assigned")), 2)
        self.assertEqual(len(repo.filter_overdue("2026-12-01")), 1)
        self.assertEqual(repo.get_record_by_id("ACT-401")["action_id"], "ACT-401")
        store_copy = repo.records_store
        store_copy["ACT-401"]["status"] = "tampered"
        self.assertEqual(repo.get_record_by_id("ACT-401")["status"], "assigned")
        a1.status = "in_progress"
        repo.update(a1)
        self.assertEqual(repo.get_record_by_id("ACT-401")["status"], "in_progress")
        self.assertEqual(repo.count_by_status(), {
            "assigned": 1,
            "in_progress": 1,
            "completed": 0,
            "failed": 0,
        })
        metrics = repo.get_summary_metrics()
        self.assertEqual(metrics["total_actions"], 2)
        self.assertEqual(metrics["unique_assignees"], 1)
        self.assertEqual(metrics["unique_incidents"], 1)
        with self.assertRaises(ValueError):
            repo.add(a1)
        self.assertIs(repo.delete("ACT-401"), True)
        self.assertEqual(repo.count(), 1)
        with self.assertRaises(ValueError):
            repo.get_by_id("ACT-401")
        with self.assertRaises(ValueError):
            repo.get_record_by_id("ACT-401")
        with self.assertRaises(ValueError):
            repo.delete("ACT-401")
        with self.assertRaises(TypeError):
            repo.add("gecersiz_nesne")
        with self.assertRaises(TypeError):
            repo.update("gecersiz_nesne")
        repo.clear()
        self.assertEqual(repo.count(), 0)
        seeded = ResponseRepository(initial_records={"first": a2})
        self.assertEqual(seeded.count(), 1)
        with self.assertRaises(TypeError):
            ResponseRepository(initial_records="not_a_dict")
        with self.assertRaises(ValueError):
            ResponseRepository(initial_records={"": a2})


# ResponseService iş akışlarını, kapasite sınırlarını, iş yükünü ve raporlamayı test eder.
class TestResponseService(unittest.TestCase):
    # Servis üzerinden aksiyon oluşturma, yürütme, iş yükü, kapanış ve hata durumlarını test eder.
    def test_service_workflows_capacity_workload_and_reporting(self) -> None:
        repo = ResponseRepository()
        service = ResponseService(
            repository=repo,
            valid_incident_ids=["INC-900"],
            valid_asset_ids=["AST-APP-01"],
            max_active_tasks_per_assignee=3,
        )
        self.assertIs(service.repository, repo)
        self.assertEqual(service.max_active_tasks_per_assignee, 3)
        c_action = service.create_containment_action(
            action_id="ACT-901",
            incident_id="INC-900",
            assignee="Caner Oz",
            due_date="2026-11-25",
            target_asset_id="AST-APP-01",
        )
        e_action = service.create_eradication_action(
            action_id="ACT-902",
            incident_id="INC-900",
            assignee="Caner Oz",
            due_date="2026-12-15",
            cleanup_method="patch_deployment",
            affected_components=["nginx", "api-gateway"],
        )
        r_action = service.create_recovery_action(
            action_id="ACT-903",
            incident_id="INC-900",
            assignee="Caner Oz",
            due_date="2026-12-18",
            restore_point="SNAP-903",
            target_service="web-svc",
        )
        with self.assertRaises(ValueError):
            service.create_recovery_action(
                action_id="ACT-904",
                incident_id="INC-900",
                assignee="Caner Oz",
                due_date="2026-12-20",
                restore_point="SNAP-904",
                target_service="extra-svc",
            )
        workload = service.calculate_assignee_workload("Caner Oz")
        self.assertEqual(workload["assignee"], "Caner Oz")
        self.assertEqual(workload["total_tasks"], 3)
        self.assertEqual(workload["active_tasks"], 3)
        self.assertEqual(workload["completed_tasks"], 0)
        self.assertEqual(workload["failed_tasks"], 0)
        self.assertEqual(workload["capacity_usage_percent"], 100.0)
        report_before = service.generate_incident_response_report(
            "INC-900", reference_date="2026-12-01"
        )
        self.assertEqual(report_before["incident_id"], "INC-900")
        self.assertEqual(report_before["total_actions"], 3)
        self.assertEqual(report_before["completed_actions"], 0)
        self.assertEqual(report_before["failed_actions"], 0)
        self.assertEqual(report_before["overdue_actions"], 1)
        self.assertEqual(report_before["completion_rate"], 0.0)
        self.assertIs(report_before["can_close_incident"], False)
        self.assertEqual(len(report_before["playbook_steps"]), 3)
        reassigned = service.assign_action("ACT-903", "Emre Ak", note="Yuk paylasimi")
        self.assertEqual(reassigned.assignee, "Emre Ak")
        self.assertEqual(len(reassigned.notes), 1)
        updated = service.update_action_status("ACT-901", "in_progress", note="Basladi")
        self.assertEqual(updated.status, "in_progress")
        exec_one = service.execute_action("ACT-901")
        self.assertEqual(exec_one["status"], "completed")
        self.assertEqual(c_action.status, "completed")
        exec_all = service.execute_all_for_incident("INC-900")
        self.assertEqual(len(exec_all), 3)
        self.assertEqual(e_action.status, "completed")
        self.assertEqual(r_action.status, "completed")
        readiness = service.evaluate_incident_closure_readiness("INC-900")
        self.assertEqual(readiness["incident_id"], "INC-900")
        self.assertIs(readiness["ready_to_close"], True)
        self.assertEqual(readiness["isolated_assets"], ["AST-APP-01"])
        self.assertEqual(readiness["remaining_tasks"], 0)
        with self.assertRaises(ValueError):
            service.assign_action("ACT-901", "Baska Kisi")
        with self.assertRaises(ValueError):
            service.create_containment_action(
                action_id="ACT-905",
                incident_id="INC-UNKNOWN",
                assignee="Yeni Kisi",
                due_date="2026-12-20",
                target_asset_id="AST-APP-01",
            )
        with self.assertRaises(ValueError):
            service.create_containment_action(
                action_id="ACT-906",
                incident_id="INC-900",
                assignee="Yeni Kisi",
                due_date="2026-12-20",
                target_asset_id="AST-UNKNOWN",
            )
        with self.assertRaises(TypeError):
            service.create_action("not_an_action")
        with self.assertRaises(ValueError):
            ResponseService(max_active_tasks_per_assignee=0)
        with self.assertRaises(ValueError):
            ResponseService(max_active_tasks_per_assignee=False)
        with self.assertRaises(ValueError):
            service.execute_all_for_incident("INC-EMPTY")
        with self.assertRaises(ValueError):
            service.generate_incident_response_report("INC-EMPTY")

    # Geciken görev sıralamasını ve başarısız görevlerin olay kapanışına etkisini test eder.
    def test_service_overdue_sorting_and_failed_tasks(self) -> None:
        service = ResponseService(max_active_tasks_per_assignee=5)
        service.create_containment_action(
            action_id="ACT-911",
            incident_id="INC-910",
            assignee="Selin Kaya",
            due_date="2026-11-15",
            target_asset_id="AST-911",
            priority_level=2,
        )
        service.create_containment_action(
            action_id="ACT-912",
            incident_id="INC-910",
            assignee="Selin Kaya",
            due_date="2026-11-20",
            target_asset_id="AST-912",
            priority_level=5,
        )
        service.create_recovery_action(
            action_id="ACT-913",
            incident_id="INC-910",
            assignee="Selin Kaya",
            due_date="2026-11-01",
            restore_point="SNAP-913",
            target_service="svc-failed",
            priority_level=5,
        )
        service.update_action_status("ACT-913", "failed", note="Hata olustu")
        overdue = service.list_overdue_actions(reference_date="2026-12-01")
        self.assertEqual([item.action_id for item in overdue], ["ACT-912", "ACT-911"])
        report = service.generate_incident_response_report("INC-910", reference_date="2026-12-01")
        self.assertEqual(report["failed_actions"], 1)
        self.assertIs(report["can_close_incident"], False)


# Aksiyon türlerinin kombinasyon matrislerini farklı parametrelerle test eder.
class TestActionMatrix(unittest.TestCase):
    # Tüm izolasyon modu, onay durumu ve öncelik kombinasyonlarını test eder.
    def test_matrix_containment_modes_approvals_and_priorities(self) -> None:
        modes = list(ContainmentAction.VALID_ISOLATION_MODES)
        approvals = [True, False]
        priorities = [1, 2, 3, 4, 5]
        idx = 0
        for mode in modes:
            for approval in approvals:
                for prio in priorities:
                    idx += 1
                    aid = f"ACT-MC{idx:03d}"
                    act = ContainmentAction(
                        action_id=aid,
                        incident_id="INC-MAT-C",
                        assignee="Matrix Test",
                        due_date="2026-12-20",
                        target_asset_id=f"AST-MC{idx:03d}",
                        isolation_mode=mode,
                        requires_approval=approval,
                        priority_level=prio,
                    )
                    self.assertEqual(act.action_id, aid)
                    self.assertEqual(act.isolation_mode, mode)
                    self.assertIs(act.requires_approval, approval)
                    self.assertEqual(act.priority_level, prio)
                    self.assertGreater(act.calculate_effort_score(), 0)
                    self.assertEqual(act.to_dict()["action_id"], aid)
                    res = act.execute_response()
                    self.assertIs(res["isolated"], True)
                    self.assertEqual(res["status"], "completed")

    # Tüm temizleme yöntemi, tarama bayrağı ve öncelik kombinasyonlarını test eder.
    def test_matrix_eradication_methods_scans_and_priorities(self) -> None:
        methods = list(EradicationAction.VALID_CLEANUP_METHODS)
        scans = [True, False]
        priorities = [1, 2, 3, 4, 5]
        idx = 0
        for method in methods:
            for scan in scans:
                for prio in priorities:
                    idx += 1
                    aid = f"ACT-ME{idx:03d}"
                    act = EradicationAction(
                        action_id=aid,
                        incident_id="INC-MAT-E",
                        assignee="Matrix Test",
                        due_date="2026-12-22",
                        cleanup_method=method,
                        affected_components=[f"svc-{idx}", f"svc-{idx}", f"worker-{idx}"],
                        verification_scan=scan,
                        priority_level=prio,
                    )
                    self.assertEqual(act.action_id, aid)
                    self.assertEqual(act.cleanup_method, method)
                    self.assertIs(act.verification_scan, scan)
                    self.assertEqual(act.priority_level, prio)
                    self.assertEqual(len(act.affected_components), 2)
                    self.assertIn(method, act.generate_playbook_step())
                    res = act.execute_response()
                    self.assertEqual(res["components_cleaned"], 2)
                    self.assertIs(res["threat_eliminated"], True)
                    self.assertEqual(res["status"], "completed")

    # Tüm doğrulama seviyesi ve öncelik kombinasyonlarını test eder.
    def test_matrix_recovery_levels_and_priorities(self) -> None:
        levels = list(RecoveryAction.VALID_VALIDATION_LEVELS)
        priorities = [1, 2, 3, 4, 5]
        idx = 0
        for level in levels:
            for prio in priorities:
                idx += 1
                aid = f"ACT-MR{idx:03d}"
                act = RecoveryAction(
                    action_id=aid,
                    incident_id="INC-MAT-R",
                    assignee="Matrix Test",
                    due_date="2026-12-25",
                    restore_point=f"SNAP-MR-{idx:03d}",
                    target_service=f"service-{idx}",
                    validation_level=level,
                    priority_level=prio,
                )
                self.assertEqual(act.action_id, aid)
                self.assertEqual(act.validation_level, level)
                self.assertEqual(act.priority_level, prio)
                self.assertGreater(act.calculate_effort_score(), 0)
                self.assertIn(level, act.generate_playbook_step())
                res = act.execute_response()
                self.assertIs(res["service_restored"], True)
                self.assertEqual(res["status"], "completed")


# Modül 4 demo betiğinin çalışmasını test eder.
class TestModule4Demo(unittest.TestCase):
    # run_module_4_demo fonksiyonunun hatasız çalıştığını doğrular.
    def test_demo_script_runs_without_error(self) -> None:
        try:
            result = run_module_4_demo()
        except (ValueError, TypeError) as error:
            self.fail(f"Demo çalışırken hata verdi: {error}")
        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()