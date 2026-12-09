from datetime import date, timedelta

from app.modules import module_1

from app.modules import module_2

from app.modules import module_3

from app.modules import module_4


# Zafiyet türüne göre temizleme görevinde kullanılacak yöntemi belirler.
CLEANUP_METHOD_BY_VULNERABILITY = {
    module_2.WeakPasswordVulnerability: "credential_reset",
    module_2.SoftwareVulnerability: "patch_deployment",
    module_2.ConfigurationVulnerability: "artifact_wipe",
}

asset_repository = module_1.AssetRepository()
asset_service = module_1.AssetService(asset_repository)
vulnerability_service = module_2.VulnerabilityService
incident_service = module_3.IncidentManagementService(module_3.IncidentRepository())


# Senaryo adımlarını ayırmak için başlık yazdırır.
def print_title(text: str) -> None:
    print(f"\n{'=' * 70}\n{text}\n{'=' * 70}")


# Verilen gün sayısı kadar sonraki tarihi "YYYY-AA-GG" metni olarak döndürür.
def days_later(days: int) -> str:
    return (date.today() + timedelta(days=days)).isoformat()


# Modül 2'ye varlık kontrolü için modül 1'in servisini verir.
def setup() -> None:
    vulnerability_service.set_asset_service(asset_service)


# Adım 1: Kurumun varlıklarını envantere ekler ve risklerini gösterir.
def register_assets() -> None:
    print_title("1) ASSET MANAGEMENT - Adding assets to the inventory (module 1)")
    asset_service.add_asset(module_1.ServerAsset(
        "AST-001", "Web Server", "10.0.0.5", "IT", "high",
        operating_system="Ubuntu 22.04", backup_enabled=False,
        is_updated=False, internet_exposed=True,
    ))
    asset_service.add_asset(module_1.WorkstationAsset(
        "AST-002", "Accounting PC", "10.0.1.20", "Accounting", "medium",
        username="ayse", antivirus_enabled=True,
        disk_encrypted=False, has_admin_privileges=False,
    ))
    for asset in asset_service.rank_assets_by_risk():
        level = asset_service.get_risk_level(asset.calculate_risk_score())
        print(f"{asset}  -> risk level: {level}")


# Adım 2: Varlıklardaki zafiyetleri kaydeder ve kayıtsız varlığın reddedildiğini gösterir.
def register_vulnerabilities() -> None:
    print_title("2) VULNERABILITY MANAGEMENT - Registering vulnerabilities (module 2)")
    vulnerabilities = [
        module_2.WeakPasswordVulnerability(
            vuln_id="V-001", asset_id="AST-001", title="Weak password on admin account",
            severity_score=9.1, due_date=date.today(), account_name="admin",
        ),
        module_2.SoftwareVulnerability(
            vuln_id="V-002", asset_id="AST-002", title="Outdated PDF reader",
            severity_score=6.5, due_date=date.today(),
            software_name="PDF Reader", software_version="9.0",
        ),
    ]
    for vulnerability in vulnerabilities:
        vulnerability.due_date = date.today() + timedelta(days=vulnerability.default_fix_days())
        vulnerability_service.register_vulnerability(vulnerability)
        print(f"Registered: {vulnerability}")
        print(f"  Advice: {vulnerability.fix_advice()}")

    unknown = module_2.ConfigurationVulnerability(
        vuln_id="V-099", asset_id="AST-999", title="Default admin panel exposed",
        severity_score=5.0, due_date=date.today(), misconfiguration="default admin panel",
    )
    try:
        vulnerability_service.register_vulnerability(unknown)
    except ValueError as error:
        print(f"Rejected: V-099 (AST-999 is not in the inventory) -> {error}")
    print(f"Priority order: {vulnerability_service.prioritize()}")


# Adım 3: Zayıf şifrenin kullanıldığı yetkisiz erişim olayını açar.
def open_incident() -> module_3.UnauthorizedAccessIncident:
    print_title("3) INCIDENT MANAGEMENT - Unauthorized access incident (module 3)")
    incident = module_3.UnauthorizedAccessIncident(
        incident_id="INC-001", asset_id="AST-001",
        description="External brute-force login to the admin account",
        source_ip="203.0.113.45", failed_attempts=50, priority="medium",
    )
    criticality = asset_service.get_asset(incident.asset_id).criticality
    old_priority = incident.priority
    incident_service.create_incident(incident, asset_criticality=criticality)
    print(f"Priority: {old_priority} -> {incident.priority} (asset criticality: {criticality})")
    incident_service.update_status(incident.incident_id, "investigating")
    print(f"Incident registered: {incident.incident_id} | status: {incident.status}")
    print(f"Threat analysis: {incident.classify_threat_vector()}")
    return incident


# Adım 4: Olay için sınırlandırma, temizleme ve kurtarma görevlerini açar.
def create_response_actions(incident: module_3.IncidentBase) -> module_4.ResponseService:
    print_title("4) RESPONSE MANAGEMENT - Creating response actions (module 4)")
    response_service = module_4.ResponseService(
        valid_incident_ids=[i.incident_id for i in incident_service.repository.list_all()],
        valid_asset_ids=[a.asset_id for a in asset_repository.get_all()],
    )
    vulnerability = vulnerability_service.list_by_asset(incident.asset_id, only_open=True)[0]
    cleanup_method = CLEANUP_METHOD_BY_VULNERABILITY[type(vulnerability)]

    response_service.create_containment_action(
        "ACT-01", incident.incident_id, "Mert", days_later(1),
        target_asset_id=incident.asset_id, isolation_mode="network_quarantine",
    )
    response_service.create_eradication_action(
        "ACT-02", incident.incident_id, "Emre", days_later(2),
        cleanup_method=cleanup_method, affected_components=[vulnerability.account_name],
    )
    response_service.create_recovery_action(
        "ACT-03", incident.incident_id, "Buse", days_later(3),
        restore_point="nightly-backup", target_service="web",
    )
    try:
        response_service.create_containment_action(
            "ACT-99", "INC-999", "Selin", days_later(1), target_asset_id="AST-001",
        )
    except ValueError as error:
        print(f"Rejected: ACT-99 -> {error}")

    for action in response_service.repository.filter_by_incident(incident.incident_id):
        print(f"{action}\n  {action.generate_playbook_step()}")
    return response_service


# Adım 5: Görevleri sırayla yürütür ve sonuçlarını diğer modüllere yansıtır.
def execute_response(incident: module_3.IncidentBase,
                     response_service: module_4.ResponseService) -> None:
    print_title("5) RESPONSE - Executing the actions")
    vulnerability = vulnerability_service.list_by_asset(incident.asset_id, only_open=True)[0]

    response_service.execute_action("ACT-01")
    asset_service.isolate_asset(incident.asset_id)
    incident_service.update_status(incident.incident_id, "contained")
    print(f"ACT-01 completed: {incident.asset_id} isolated, incident -> {incident.status}")

    vulnerability_service.change_status(vulnerability.vuln_id, "in_fix")
    response_service.execute_action("ACT-02")
    vulnerability_service.change_status(vulnerability.vuln_id, "fixed")
    print(f"ACT-02 completed: vulnerability {vulnerability.vuln_id} -> {vulnerability.status}")

    response_service.execute_action("ACT-03")
    print("ACT-03 completed: web service restored from backup")


# Adım 6: Olay kapatılmaya hazırsa olayı kapatır ve varlığı yeniden aktif eder.
def close_incident(incident: module_3.IncidentBase,
                   response_service: module_4.ResponseService) -> None:
    print_title("6) CLOSING THE INCIDENT")
    readiness = response_service.evaluate_incident_closure_readiness(incident.incident_id)
    print(f"Closure readiness: {readiness}")
    if not readiness["ready_to_close"]:
        print("The incident stays open because some actions are not completed.")
        return
    incident_service.update_status(incident.incident_id, "closed")
    for asset_id in readiness["isolated_assets"]:
        asset_service.restore_asset(asset_id)
    print(f"{incident.incident_id} closed, {incident.asset_id} is active again: "
          f"{asset_service.get_asset(incident.asset_id).status}")


# Adım 7: Her modülün son durum raporunu yazdırır.
def print_reports(incident: module_3.IncidentBase,
                  response_service: module_4.ResponseService) -> None:
    print_title("7) REPORTS")
    inventory = asset_service.get_inventory_summary()
    print(f"Asset inventory: {inventory['status_counts']} | "
          f"average risk: {inventory['average_risk']}")

    report = vulnerability_service.summary_report()
    print(f"Vulnerabilities: total {report['total']} | by status: {report['by_status']}")

    print(f"Open incidents: {len(incident_service.list_open_incidents())} | "
          f"by type: {incident_service.get_statistics_by_type()}")

    response_report = response_service.generate_incident_response_report(incident.incident_id)
    print(f"Response: {response_report['completed_actions']}/"
          f"{response_report['total_actions']} actions completed | "
          f"total effort: {response_report['total_effort_score']}")


# Senaryonun bütün adımlarını sırasıyla çalıştırır.
def run_scenario() -> None:
    setup()
    register_assets()
    register_vulnerabilities()
    incident = open_incident()
    response_service = create_response_actions(incident)
    execute_response(incident, response_service)
    close_incident(incident, response_service)
    print_reports(incident, response_service)


if __name__ == "__main__":
    run_scenario()
