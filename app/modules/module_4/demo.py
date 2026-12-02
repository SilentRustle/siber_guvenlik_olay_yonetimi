from app.modules.module_4.base import ResponseModuleError
from app.modules.module_4.implementations import (
    ContainmentAction,
    EradicationAction,
    RecoveryAction,
    ResponseService,
)
from app.modules.module_4.repository import ResponseRepository


# Modül 4 müdahale yönetim yaşam döngüsünü uçtan uca gösteren demo senaryosu.
def run_module_4_demo():
    repository = ResponseRepository()
    service = ResponseService(repository=repository, max_active_tasks_per_assignee=4)

    containment = ContainmentAction(
        action_id="ACT-101",
        incident_id="INC-2026-01",
        assignee="Ahmet Yılmaz",
        due_date="2026-12-05",
        target_asset_id="AST-SRV-01",
        isolation_mode="network_quarantine",
    )
    eradication = EradicationAction(
        action_id="ACT-102",
        incident_id="INC-2026-01",
        assignee="Zeynep Kaya",
        due_date="2026-12-06",
        cleanup_method="malware_removal",
        affected_component="web_app_service",
        requires_reboot=True,
    )
    recovery = RecoveryAction(
        action_id="ACT-103",
        incident_id="INC-2026-01",
        assignee="Ahmet Yılmaz",
        due_date="2026-12-07",
        restore_point="SNAP-2026-12-01-CLEAN",
        validation_level="full_integrity",
        estimated_downtime_minutes=45,
    )
    overdue_task = ContainmentAction(
        action_id="ACT-104",
        incident_id="INC-2026-02",
        assignee="Mehmet Demir",
        due_date="2026-11-28",
        target_asset_id="AST-WKS-14",
        isolation_mode="vlan_block",
    )

    for task in (containment, eradication, recovery, overdue_task):
        service.create_action(task)

    print("=== Başlangıç Görev Listesi ===")
    for item in repository.list_all():
        print(item)

    print("\n=== Çok Biçimli Müdahale Yürütme (INC-2026-01) ===")
    execution_outputs = service.execute_all_for_incident("INC-2026-01")
    for output in execution_outputs:
        print(output)

    print("\n=== Geciken Görevler (Referans Tarih: 2026-12-02) ===")
    overdue_items = service.list_overdue_actions(reference_date="2026-12-02")
    for item in overdue_items:
        print(f"Geciken: {item.action_id} | Sorumlu: {item.assignee} | Son Tarih: {item.due_date}")

    print("\n=== Sorumlu İş Yükü Özeti ===")
    print(service.calculate_assignee_workload("Ahmet Yılmaz"))

    print("\n=== Olay Müdahale Raporu (INC-2026-01) ===")
    report = service.generate_incident_response_report("INC-2026-01", reference_date="2026-12-02")
    print(f"Tamamlanma Oranı: %{report['completion_rate']}")
    print(f"Olay Kapatılabilir mi?: {report['can_close_incident']}")
    print(f"İzole Edilen Varlıklar: {report['isolated_assets']}")

    try:
        service.update_action_status("ACT-101", "assigned")
    except ResponseModuleError as err:
        print(f"\nBeklenen Durum Geçiş Hatası Yakalandı: {err}")


if __name__ == "__main__":
    run_module_4_demo()