import pytest

from app.modules.module_4 import (
    ContainmentAction,
    EradicationAction,
    RecoveryAction,
    ResponseActionBase,
    ResponseRepository,
    ResponseService,
)
from app.modules.module_4.demo import run_module_4_demo


def test_base_is_abstract() -> None:
    with pytest.raises(TypeError):
        ResponseActionBase(
            action_id="ACT-001",
            incident_id="INC-001",
            assignee="Ali Veli",
            due_date="2026-12-20",
        )


def test_base_date_and_identifier_validations() -> None:
    assert ResponseActionBase.validate_date_format("2026-12-03") is True
    assert ResponseActionBase.validate_date_format("2024-02-29") is True
    assert ResponseActionBase.validate_date_format("2026-2-3") is False
    assert ResponseActionBase.validate_date_format("2026-02-30") is False
    assert ResponseActionBase.validate_date_format("2026/12/03") is False
    assert ResponseActionBase.validate_date_format("") is False
    assert ResponseActionBase.validate_date_format(None) is False
    assert ResponseActionBase.validate_identifier("ACT-101", "ACT") is True
    assert ResponseActionBase.validate_identifier("INC-2026_01-A", "INC") is True
    assert ResponseActionBase.validate_identifier("AST-1", "AST") is False
    assert ResponseActionBase.validate_identifier("ACT-Turkce", "ACT") is False
    assert ResponseActionBase.validate_identifier("WRONG-101", "ACT") is False
    assert ResponseActionBase.validate_identifier("", "ACT") is False
    assert ResponseActionBase.validate_identifier("ACT-101", "") is False


def test_base_status_helpers_and_defensive_copies() -> None:
    supported = ResponseActionBase.get_supported_statuses()
    assert supported == ["assigned", "in_progress", "completed", "failed"]
    supported.append("extra")
    assert ResponseActionBase.get_supported_statuses() == [
        "assigned",
        "in_progress",
        "completed",
        "failed",
    ]
    assert ResponseActionBase.get_allowed_next_statuses("assigned") == ["in_progress", "failed"]
    assert ResponseActionBase.get_allowed_next_statuses("in_progress") == ["completed", "failed"]
    assert ResponseActionBase.get_allowed_next_statuses("completed") == []
    assert ResponseActionBase.get_allowed_next_statuses("failed") == ["assigned"]
    with pytest.raises(ValueError):
        ResponseActionBase.get_allowed_next_statuses("invalid_status")


def test_base_field_validation_errors() -> None:
    base_kwargs = {
        "action_id": "ACT-700",
        "incident_id": "INC-700",
        "assignee": "Valid User",
        "due_date": "2026-12-20",
        "target_asset_id": "AST-700",
    }
    for bad_id in ["", "   ", "NO-PREFIX", "ACT-1", None, 123]:
        with pytest.raises(ValueError):
            ContainmentAction(**dict(base_kwargs, action_id=bad_id))
    for bad_inc in ["", "   ", "BAD-INC", "INC-1", None, 123]:
        with pytest.raises(ValueError):
            ContainmentAction(**dict(base_kwargs, incident_id=bad_inc))
    for bad_assignee in ["", "  ", "ab", None, 123]:
        with pytest.raises(ValueError):
            ContainmentAction(**dict(base_kwargs, assignee=bad_assignee))
    for bad_date in ["", "2026-13-01", "2026-02-30", "12-12-2026", None, 20261220]:
        with pytest.raises(ValueError):
            ContainmentAction(**dict(base_kwargs, due_date=bad_date))
    for bad_prio in [0, -1, 6, True, False, 2.5, "3", None]:
        with pytest.raises(ValueError):
            ContainmentAction(**dict(base_kwargs, priority_level=bad_prio))
    for bad_status in ["", "pending", "ASSIGNED", None, 1]:
        with pytest.raises(ValueError):
            ContainmentAction(**dict(base_kwargs, status=bad_status))


def test_status_transitions_notes_and_deadlines() -> None:
    act = ContainmentAction(
        action_id="ACT-601",
        incident_id="INC-2026-60",
        assignee="Burak Yildiz",
        due_date="2026-12-10",
        target_asset_id="AST-DB-09",
    )
    assert act.status == "assigned"
    assert act.completed_at is None
    assert act.days_remaining("2026-12-10") == 0
    assert act.days_remaining("2026-12-07") == 3
    assert act.days_remaining("2026-12-15") == -5
    assert act.is_overdue("2026-12-10") is False
    assert act.is_overdue("2026-12-11") is True
    act.status = "in_progress"
    assert act.status == "in_progress"
    assert act.completed_at is None
    act.status = "completed"
    assert act.status == "completed"
    assert act.completed_at is not None
    assert act.is_overdue("2026-12-20") is False
    with pytest.raises(ValueError):
        act.status = "in_progress"
    act.add_note("Ilk not")
    notes_ref = act.notes
    notes_ref.append("Dis not")
    assert len(act.notes) == 1
    assert "Ilk not" in act.notes[0]
    for bad_note in ["", "   ", None, 123]:
        with pytest.raises(ValueError):
            act.add_note(bad_note)
    with pytest.raises(ValueError):
        act.is_overdue("bad-date")
    with pytest.raises(ValueError):
        act.days_remaining("bad-date")


def test_containment_action_lifecycle_and_modes() -> None:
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
    assert action.action_id == "ACT-101"
    assert action.incident_id == "INC-2026-01"
    assert action.assignee == "Ahmet Yılmaz"
    assert action.due_date == "2026-12-01"
    assert action.target_asset_id == "AST-SRV-01"
    assert action.is_asset_isolated is False
    assert action.calculate_effort_score() == 5.25
    assert "[SINIRLANDIRMA]" in action.generate_playbook_step()
    assert "Yönetici onayı alınarak" in action.generate_playbook_step()
    assert "[ContainmentAction]" in str(action)
    result = action.execute_response()
    assert result["action_id"] == "ACT-101"
    assert result["phase"] == "containment"
    assert result["target_asset_id"] == "AST-SRV-01"
    assert result["isolation_mode"] == "network_quarantine"
    assert result["isolated"] is True
    assert result["status"] == "completed"
    assert action.is_asset_isolated is True
    snapshot = action.to_dict()
    assert snapshot["action_type"] == "ContainmentAction"
    assert snapshot["is_asset_isolated"] is True
    assert snapshot["estimated_effort"] == 5.25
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
        assert item.isolation_mode == mode
        assert item.calculate_effort_score() > 0
        assert "Otomatik kural ile" in item.generate_playbook_step()


def test_containment_invalid_assignments() -> None:
    action = ContainmentAction(
        action_id="ACT-110",
        incident_id="INC-2026-01",
        assignee="Ahmet Yılmaz",
        due_date="2026-12-10",
        target_asset_id="AST-SRV-10",
    )
    for bad_asset in ["", "   ", "INVALID-01", "AST-1", 123, None]:
        with pytest.raises(ValueError):
            action.target_asset_id = bad_asset
    for bad_mode in ["", "unknown", "NETWORK_QUARANTINE", None, 10]:
        with pytest.raises(ValueError):
            action.isolation_mode = bad_mode
    for bad_flag in ["true", "false", 1, 0, None, []]:
        with pytest.raises(ValueError):
            action.requires_approval = bad_flag


def test_eradication_action_lifecycle_and_methods() -> None:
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
    assert action.affected_components == ["auth-svc", "worker-node"]
    assert action.threat_eliminated is False
    assert action.calculate_effort_score() == 6.5
    assert "[TEMİZLEME]" in action.generate_playbook_step()
    assert "bütünlük taraması" in action.generate_playbook_step()
    comps_copy = action.affected_components
    comps_copy.append("injected")
    assert action.affected_components == ["auth-svc", "worker-node"]
    result = action.execute_response()
    assert result["action_id"] == "ACT-201"
    assert result["phase"] == "eradication"
    assert result["cleanup_method"] == "malware_removal"
    assert result["components_cleaned"] == 2
    assert result["verification_scan"] is True
    assert result["threat_eliminated"] is True
    assert result["status"] == "completed"
    assert action.threat_eliminated is True
    snapshot = action.to_dict()
    assert snapshot["action_type"] == "EradicationAction"
    assert snapshot["threat_eliminated"] is True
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
        assert item.cleanup_method == method
        assert "kayıtları arşivle" in item.generate_playbook_step()


def test_eradication_invalid_assignments() -> None:
    action = EradicationAction(
        action_id="ACT-210",
        incident_id="INC-2026-02",
        assignee="Zeynep Kaya",
        due_date="2026-12-15",
        cleanup_method="credential_reset",
        affected_components=["iam-service"],
    )
    for bad_method in ["", "wipe_all", "CREDENTIAL_RESET", None, 99]:
        with pytest.raises(ValueError):
            action.cleanup_method = bad_method
    for bad_comps in [[], "not_list", None, 123, ["   "], ["ok", ""], ["ok", 5]]:
        with pytest.raises(ValueError):
            action.affected_components = bad_comps
    for bad_scan in ["yes", 1, 0, None]:
        with pytest.raises(ValueError):
            action.verification_scan = bad_scan


def test_recovery_action_lifecycle_and_levels() -> None:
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
    assert action.service_restored is False
    assert action.calculate_effort_score() == 4.9
    assert "[KURTARMA]" in action.generate_playbook_step()
    assert "billing-api" in action.generate_playbook_step()
    result = action.execute_response()
    assert result["action_id"] == "ACT-301"
    assert result["phase"] == "recovery"
    assert result["target_service"] == "billing-api"
    assert result["restore_point"] == "SNAP-2026-12-01"
    assert result["validation_level"] == "full_regression"
    assert result["service_restored"] is True
    assert result["status"] == "completed"
    assert action.service_restored is True
    snapshot = action.to_dict()
    assert snapshot["action_type"] == "RecoveryAction"
    assert snapshot["service_restored"] is True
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
        assert item.validation_level == level
        assert item.calculate_effort_score() > 0


def test_recovery_invalid_assignments() -> None:
    action = RecoveryAction(
        action_id="ACT-310",
        incident_id="INC-2026-03",
        assignee="Mehmet Demir",
        due_date="2026-12-10",
        restore_point="SNAP-VALID",
        target_service="order-api",
    )
    for bad_snap in ["", "   ", "ab", None, 123]:
        with pytest.raises(ValueError):
            action.restore_point = bad_snap
    for bad_svc in ["", "   ", None, 404]:
        with pytest.raises(ValueError):
            action.target_service = bad_svc
    for bad_lvl in ["", "smoke", "FULL_REGRESSION", None, 12]:
        with pytest.raises(ValueError):
            action.validation_level = bad_lvl


def test_repository_crud_filtering_snapshots_and_metrics() -> None:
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
        assignee="deniz arslan",
        due_date="2026-12-20",
        restore_point="SNAP-10",
        target_service="auth-api",
    )
    repo.add(a1)
    repo.add(a2)
    assert repo.count() == 2
    assert len(repo.get_all()) == 2
    assert len(repo.list_all()) == 2
    assert len(repo.get_all_as_dicts()) == 2
    assert len(repo.filter_by_assignee("DENIZ ARSLAN")) == 2
    assert len(repo.filter_by_incident("INC-10")) == 2
    assert len(repo.filter_by_action_type("ContainmentAction")) == 1
    assert len(repo.filter_by_status("assigned")) == 2
    assert len(repo.filter_overdue("2026-12-01")) == 1
    assert repo.get_record_by_id("ACT-401")["action_id"] == "ACT-401"
    store_copy = repo.records_store
    store_copy["ACT-401"]["status"] = "tampered"
    assert repo.get_record_by_id("ACT-401")["status"] == "assigned"
    a1.status = "in_progress"
    repo.update(a1)
    assert repo.get_record_by_id("ACT-401")["status"] == "in_progress"
    assert repo.count_by_status() == {
        "assigned": 1,
        "in_progress": 1,
        "completed": 0,
        "failed": 0,
    }
    metrics = repo.get_summary_metrics()
    assert metrics["total_actions"] == 2
    assert metrics["unique_assignees"] == 1
    assert metrics["unique_incidents"] == 1
    with pytest.raises(ValueError):
        repo.add(a1)
    assert repo.delete("ACT-401") is True
    assert repo.count() == 1
    with pytest.raises(ValueError):
        repo.get_by_id("ACT-401")
    with pytest.raises(ValueError):
        repo.get_record_by_id("ACT-401")
    with pytest.raises(ValueError):
        repo.delete("ACT-401")
    with pytest.raises(TypeError):
        repo.add("gecersiz_nesne")
    with pytest.raises(TypeError):
        repo.update("gecersiz_nesne")
    repo.clear()
    assert repo.count() == 0
    seeded = ResponseRepository(initial_records={"first": a2})
    assert seeded.count() == 1
    with pytest.raises(TypeError):
        ResponseRepository(initial_records="not_a_dict")
    with pytest.raises(ValueError):
        ResponseRepository(initial_records={"": a2})


def test_service_workflows_capacity_workload_and_reporting() -> None:
    repo = ResponseRepository()
    service = ResponseService(
        repository=repo,
        valid_incident_ids=["INC-900"],
        valid_asset_ids=["AST-APP-01"],
        max_active_tasks_per_assignee=3,
    )
    assert service.repository is repo
    assert service.max_active_tasks_per_assignee == 3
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
    with pytest.raises(ValueError):
        service.create_recovery_action(
            action_id="ACT-904",
            incident_id="INC-900",
            assignee="Caner Oz",
            due_date="2026-12-20",
            restore_point="SNAP-904",
            target_service="extra-svc",
        )
    workload = service.calculate_assignee_workload("caner oz")
    assert workload["assignee"] == "Caner Oz"
    assert workload["total_tasks"] == 3
    assert workload["active_tasks"] == 3
    assert workload["completed_tasks"] == 0
    assert workload["failed_tasks"] == 0
    assert workload["capacity_usage_percent"] == 100.0
    report_before = service.generate_incident_response_report("INC-900", reference_date="2026-12-01")
    assert report_before["incident_id"] == "INC-900"
    assert report_before["total_actions"] == 3
    assert report_before["completed_actions"] == 0
    assert report_before["failed_actions"] == 0
    assert report_before["overdue_actions"] == 1
    assert report_before["completion_rate"] == 0.0
    assert report_before["can_close_incident"] is False
    assert len(report_before["playbook_steps"]) == 3
    reassigned = service.assign_action("ACT-903", "Emre Ak", note="Yuk paylasimi")
    assert reassigned.assignee == "Emre Ak"
    assert len(reassigned.notes) == 1
    updated = service.update_action_status("ACT-901", "in_progress", note="Basladi")
    assert updated.status == "in_progress"
    exec_one = service.execute_action("ACT-901")
    assert exec_one["status"] == "completed"
    assert c_action.status == "completed"
    exec_all = service.execute_all_for_incident("INC-900")
    assert len(exec_all) == 3
    assert e_action.status == "completed"
    assert r_action.status == "completed"
    readiness = service.evaluate_incident_closure_readiness("INC-900")
    assert readiness["incident_id"] == "INC-900"
    assert readiness["ready_to_close"] is True
    assert readiness["isolated_assets"] == ["AST-APP-01"]
    assert readiness["remaining_tasks"] == 0
    with pytest.raises(ValueError):
        service.assign_action("ACT-901", "Baska Kisi")
    with pytest.raises(ValueError):
        service.create_containment_action(
            action_id="ACT-905",
            incident_id="INC-UNKNOWN",
            assignee="Yeni Kisi",
            due_date="2026-12-20",
            target_asset_id="AST-APP-01",
        )
    with pytest.raises(ValueError):
        service.create_containment_action(
            action_id="ACT-906",
            incident_id="INC-900",
            assignee="Yeni Kisi",
            due_date="2026-12-20",
            target_asset_id="AST-UNKNOWN",
        )
    with pytest.raises(TypeError):
        service.create_action("not_an_action")
    with pytest.raises(ValueError):
        ResponseService(max_active_tasks_per_assignee=0)
    with pytest.raises(ValueError):
        ResponseService(max_active_tasks_per_assignee=False)
    with pytest.raises(ValueError):
        service.execute_all_for_incident("INC-EMPTY")
    with pytest.raises(ValueError):
        service.generate_incident_response_report("INC-EMPTY")


def test_service_overdue_sorting_and_failed_tasks() -> None:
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
    assert [item.action_id for item in overdue] == ["ACT-912", "ACT-911"]
    report = service.generate_incident_response_report("INC-910", reference_date="2026-12-01")
    assert report["failed_actions"] == 1
    assert report["can_close_incident"] is False


def test_matrix_containment_modes_approvals_and_priorities() -> None:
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
                assert act.action_id == aid
                assert act.isolation_mode == mode
                assert act.requires_approval is approval
                assert act.priority_level == prio
                assert act.calculate_effort_score() > 0
                assert act.to_dict()["action_id"] == aid
                res = act.execute_response()
                assert res["isolated"] is True
                assert res["status"] == "completed"


def test_matrix_eradication_methods_scans_and_priorities() -> None:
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
                assert act.action_id == aid
                assert act.cleanup_method == method
                assert act.verification_scan is scan
                assert act.priority_level == prio
                assert len(act.affected_components) == 2
                assert method in act.generate_playbook_step()
                res = act.execute_response()
                assert res["components_cleaned"] == 2
                assert res["threat_eliminated"] is True
                assert res["status"] == "completed"


def test_matrix_recovery_levels_and_priorities() -> None:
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
            assert act.action_id == aid
            assert act.validation_level == level
            assert act.priority_level == prio
            assert act.calculate_effort_score() > 0
            assert level in act.generate_playbook_step()
            res = act.execute_response()
            assert res["service_restored"] is True
            assert res["status"] == "completed"


def test_demo_script_runs_without_error(capsys: pytest.CaptureFixture[str]) -> None:
    run_module_4_demo()
    captured = capsys.readouterr()
    assert "Başlangıç Görev Listesi" in captured.out
    assert "Beklenen Durum Geçiş Hatası Yakalandı" in captured.out