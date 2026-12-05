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


def test_base_validations_and_helpers() -> None:
    assert ResponseActionBase.validate_date_format("2026-12-03") is True
    assert ResponseActionBase.validate_date_format("2026-2-3") is False
    assert ResponseActionBase.validate_date_format("2026-02-30") is False
    assert ResponseActionBase.validate_date_format("2026/12/03") is False

    assert ResponseActionBase.validate_identifier("ACT-101", "ACT") is True
    assert ResponseActionBase.validate_identifier("INC-2026_01-A", "INC") is True
    assert ResponseActionBase.validate_identifier("AST-1", "AST") is False
    assert ResponseActionBase.validate_identifier("ACT-Turkce", "ACT") is False
    assert ResponseActionBase.validate_identifier("WRONG-101", "ACT") is False


def test_containment_action_lifecycle_and_validation() -> None:
    action = ContainmentAction(
        action_id="ACT-101",
        incident_id="INC-2026-01",
        assignee="Ahmet Yılmaz",
        due_date="2026-12-01",
        target_asset_id="AST-SRV-01",
        isolation_mode="network_quarantine",
        requires_approval=True,
        priority_level=4,
    )

    assert action.status == "assigned"
    assert action.is_asset_isolated is False
    assert action.is_overdue("2026-12-02") is True
    assert action.is_overdue("2026-12-01") is False
    assert action.days_remaining("2026-12-03") == -2
    assert action.calculate_effort_score() == 5.25
    assert "[SINIRLANDIRMA]" in action.generate_playbook_step()

    result = action.execute_response()
    assert result["isolated"] is True
    assert result["status"] == "completed"
    assert action.status == "completed"
    assert action.completed_at is not None
    assert action.is_overdue("2026-12-10") is False
    assert len(action.notes) == 1

    with pytest.raises(ValueError):
        action.status = "assigned"

    with pytest.raises(ValueError):
        ContainmentAction(
            action_id="ACT-102",
            incident_id="INC-2026-01",
            assignee="Ahmet Yılmaz",
            due_date="2026-12-10",
            target_asset_id="INVALID-01",
        )


def test_eradication_action_deduplication_and_execution() -> None:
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
    assert action.calculate_effort_score() == 6.5
    assert "bütünlük taraması" in action.generate_playbook_step()

    result = action.execute_response()
    assert result["components_cleaned"] == 2
    assert result["threat_eliminated"] is True
    assert action.threat_eliminated is True

    with pytest.raises(ValueError):
        EradicationAction(
            action_id="ACT-202",
            incident_id="INC-2026-02",
            assignee="Zeynep Kaya",
            due_date="2026-12-15",
            cleanup_method="malware_removal",
            affected_components=[],
        )


def test_recovery_action_execution() -> None:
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

    assert action.calculate_effort_score() == 4.9
    assert "billing-api" in action.generate_playbook_step()

    result = action.execute_response()
    assert result["service_restored"] is True
    assert result["status"] == "completed"
    assert action.service_restored is True


def test_repository_crud_filtering_and_snapshots() -> None:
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
    assert len(repo.filter_overdue("2026-12-01")) == 1
    assert repo.get_record_by_id("ACT-401")["action_id"] == "ACT-401"

    with pytest.raises(ValueError):
        repo.add(a1)

    assert repo.delete("ACT-401") is True
    assert repo.count() == 1

    with pytest.raises(ValueError):
        repo.get_by_id("ACT-401")

    with pytest.raises(TypeError):
        repo.add("gecersiz_nesne")  # type: ignore[arg-type]


def test_service_workflows_workload_and_reporting() -> None:
    repo = ResponseRepository()
    service = ResponseService(
        repository=repo,
        valid_incident_ids=["INC-900"],
        valid_asset_ids=["AST-APP-01"],
        max_active_tasks_per_assignee=3,
    )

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

    workload = service.calculate_assignee_workload("caner oz")
    assert workload["active_tasks"] == 2
    assert workload["capacity_usage_percent"] == pytest.approx(66.7, abs=0.1)

    report_before = service.generate_incident_response_report("INC-900", reference_date="2026-12-01")
    assert report_before["total_actions"] == 2
    assert report_before["overdue_actions"] == 1
    assert report_before["can_close_incident"] is False

    executed = service.execute_all_for_incident("INC-900")
    assert len(executed) == 2
    assert c_action.status == "completed"
    assert e_action.status == "completed"

    readiness = service.evaluate_incident_closure_readiness("INC-900")
    assert readiness["ready_to_close"] is True
    assert readiness["remaining_tasks"] == 0
    assert readiness["isolated_assets"] == ["AST-APP-01"]

    with pytest.raises(ValueError):
        service.create_containment_action(
            action_id="ACT-903",
            incident_id="INC-UNKNOWN",
            assignee="Caner Oz",
            due_date="2026-12-15",
            target_asset_id="AST-APP-01",
        )


def test_service_capacity_limit_and_reassignment() -> None:
    service = ResponseService(max_active_tasks_per_assignee=2)
    service.create_recovery_action(
        action_id="ACT-500",
        incident_id="INC-500",
        assignee="Selin Kaya",
        due_date="2026-12-20",
        restore_point="SNAP-500",
        target_service="svc-0",
    )
    service.create_recovery_action(
        action_id="ACT-501",
        incident_id="INC-500",
        assignee="Selin Kaya",
        due_date="2026-12-20",
        restore_point="SNAP-500",
        target_service="svc-1",
    )

    with pytest.raises(ValueError):
        service.create_recovery_action(
            action_id="ACT-502",
            incident_id="INC-500",
            assignee="Selin Kaya",
            due_date="2026-12-20",
            restore_point="SNAP-500",
            target_service="svc-overflow",
        )

    reassigned = service.assign_action("ACT-500", "Emre Ak", note="Yuk dengeleme")
    assert reassigned.assignee == "Emre Ak"
    assert len(reassigned.notes) == 1


def test_demo_script_runs_without_error(capsys: pytest.CaptureFixture[str]) -> None:
    run_module_4_demo()
    captured = capsys.readouterr()
    assert "Başlangıç Görev Listesi" in captured.out
    assert "Beklenen Durum Geçiş Hatası Yakalandı" in captured.out