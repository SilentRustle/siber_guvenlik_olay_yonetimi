from datetime import date, timedelta

from .implementations import (
    SoftwareVulnerability,
    ConfigurationVulnerability,
    WeakPasswordVulnerability,
    VulnerabilityService,
)


# Demo'da her varlığı envanterde var sayan sahte varlık servisi
class FakeAssetService:
    # Her varlık kimliği için True döndürür
    def get_asset(self, asset_id: str) -> bool:
        return True


# Sahte varlık servisiyle demoyu çalıştırır ve önceki servisi geri yükler
def run_demo() -> None:
    previous_asset_service = VulnerabilityService._asset_service
    VulnerabilityService.set_asset_service(FakeAssetService())

    _demo()

    VulnerabilityService.set_asset_service(previous_asset_service)


# Modül 2'nin tek başına çalışan kullanım senaryosunu adım adım çalıştırır
def _demo() -> None:
    today = date.today()

    print("===== 1) Creating 10 vulnerabilities =====\n")
    v1 = SoftwareVulnerability(vuln_id="V1", asset_id="srv-01", title="Outdated Apache", severity_score=9.8, due_date=today - timedelta(days=10), software_name="Apache", software_version="2.4.49")
    v2 = SoftwareVulnerability(vuln_id="V2", asset_id="srv-01", title="Outdated OpenSSL", severity_score=7.4, due_date=today + timedelta(days=20), software_name="OpenSSL", software_version="1.1.1k")
    v3 = SoftwareVulnerability(vuln_id="V3", asset_id="ws-01", title="Outdated browser", severity_score=5.3, due_date=today + timedelta(days=15), software_name="Chrome", software_version="98.0")
    v4 = ConfigurationVulnerability(vuln_id="V4", asset_id="srv-01", title="SSH root login enabled", severity_score=6.5, due_date=today - timedelta(days=3), misconfiguration="PermitRootLogin yes")
    v5 = ConfigurationVulnerability(vuln_id="V5", asset_id="db-01", title="Database open to internet", severity_score=8.2, due_date=today + timedelta(days=5), misconfiguration="bind-address 0.0.0.0")
    v6 = ConfigurationVulnerability(vuln_id="V6", asset_id="ws-01", title="Firewall disabled", severity_score=4.0, due_date=today + timedelta(days=30), misconfiguration="firewall off")
    v7 = WeakPasswordVulnerability(vuln_id="V7", asset_id="fw-01", title="Default admin password", severity_score=9.1, due_date=today + timedelta(days=1), account_name="admin")
    v8 = WeakPasswordVulnerability(vuln_id="V8", asset_id="ws-01", title="Weak user password", severity_score=3.5, due_date=today - timedelta(days=1), account_name="ayse.k")
    v9 = WeakPasswordVulnerability(vuln_id="V9", asset_id="db-01", title="Weak root password", severity_score=8.8, due_date=today + timedelta(days=2), account_name="root")
    v10 = SoftwareVulnerability(vuln_id="V10", asset_id="db-01", title="Outdated PostgreSQL", severity_score=0, due_date=today + timedelta(days=40), software_name="PostgreSQL", software_version="12.1")
    vulnerabilities = [v1, v2, v3, v4, v5, v6, v7, v8, v9, v10]
    v99 = ConfigurationVulnerability(vuln_id="V99", asset_id="srv-02", title="Never registered", severity_score=5.0, due_date=today, misconfiguration="debug mode on")
    print(f"{len(vulnerabilities)} vulnerabilities created.")

    print("\n===== 2) Registering vulnerabilities =====\n")
    for v in vulnerabilities:
        try:
            VulnerabilityService.register_vulnerability(v)
            print(f"[SUCCESS] {v.vuln_id} registered.")
        except (ValueError, TypeError) as error:
            print(f"[FAILED]  {v.vuln_id} could not be registered: {error}")

    try:
        VulnerabilityService.register_vulnerability(v1)
        print("[SUCCESS] V1 registered a second time.")
    except (ValueError, TypeError) as error:
        print(f"[FAILED]  V1 could not be registered a second time: {error}")

    print("\n===== 3) Creating invalid vulnerabilities =====\n")
    try:
        SoftwareVulnerability(vuln_id="V11", asset_id="srv-01", title="Score too high", severity_score=15, due_date=today, software_name="Nginx", software_version="1.18")
        print("[SUCCESS] V11 created with score 15.")
    except (ValueError, TypeError) as error:
        print(f"[FAILED]  V11 could not be created: {error}")

    try:
        SoftwareVulnerability(vuln_id="V12", asset_id="srv-01", title="Wrong date format", severity_score=5, due_date="31.12.2026", software_name="Nginx", software_version="1.18")
        print("[SUCCESS] V12 created with date 31.12.2026.")
    except (ValueError, TypeError) as error:
        print(f"[FAILED]  V12 could not be created: {error}")

    try:
        WeakPasswordVulnerability(vuln_id="V13", asset_id="srv-01", title="Empty account", severity_score=5, due_date=today, account_name="   ")
        print("[SUCCESS] V13 created with an empty account name.")
    except (ValueError, TypeError) as error:
        print(f"[FAILED]  V13 could not be created: {error}")

    print("\n===== 4) Changing statuses =====\n")
    for v, new_status in [(v2, "in_fix"), (v2, "fixed"), (v3, "fixed"), (v4, "accepted"), (v4, "open"), (v4, "fixed"), (v6, "closed"), (v99, "in_fix")]:
        old_status = v.status
        try:
            VulnerabilityService.change_status(v.vuln_id, new_status)
            print(f"[SUCCESS] {v.vuln_id}: {old_status} -> {new_status}")
        except (ValueError, TypeError) as error:
            print(f"[FAILED]  {v.vuln_id}: {old_status} -> {new_status} (error: {error})")

    print("\n===== 5) Changing scores =====\n")
    for v, new_score in [(v8, 9.5), (v8, -2), (v3, "high"), (v99, 7.0)]:
        old_score, old_level = v.severity_score, v.severity_level
        try:
            VulnerabilityService.change_severity_score(v.vuln_id, new_score)
            print(f"[SUCCESS] {v.vuln_id}: {old_score} ({old_level}) -> {v.severity_score} ({v.severity_level})")
        except (ValueError, TypeError) as error:
            print(f"[FAILED]  {v.vuln_id}: {old_score} ({old_level}) -> {new_score!r} (error: {error})")

    print("\n===== 6) Changing titles =====\n")
    for v, new_title in [(v6, "Host firewall disabled"), (v6, "   "), (v5, None)]:
        old_title = v.title
        try:
            VulnerabilityService.change_title(v.vuln_id, new_title)
            print(f"[SUCCESS] {v.vuln_id}: {old_title!r} -> {v.title!r}")
        except (ValueError, TypeError) as error:
            print(f"[FAILED]  {v.vuln_id}: {old_title!r} -> {new_title!r} (error: {error})")

    print("\n===== 7) Finding and removing =====\n")
    for v in [v7, v99]:
        print(f"Find {v.vuln_id}: {VulnerabilityService.find_vulnerability(v.vuln_id)!r}")

    for v in [v10, v10]:
        try:
            VulnerabilityService.remove_vulnerability(v.vuln_id)
            print(f"[SUCCESS] {v.vuln_id}: registered -> removed")
        except (ValueError, TypeError) as error:
            print(f"[FAILED]  {v.vuln_id}: could not be removed (error: {error})")

    print("\n===== 8) Determining severity level =====\n")
    for score in [0, 3.9, 4.0, 7.0, 9.0, 11]:
        try:
            print(f"[SUCCESS] score {score} -> {VulnerabilityService.determine_severity_level(score)}")
        except (ValueError, TypeError) as error:
            print(f"[FAILED]  score {score}: {error}")

    print("\n===== 9) Listing =====\n")
    print("Vulnerabilities of srv-01 (highest score first):")
    for v in VulnerabilityService.list_by_asset("srv-01"):
        print(f"  {v}")

    print("Only open vulnerabilities of srv-01:")
    for v in VulnerabilityService.list_by_asset("srv-01", only_open=True):
        print(f"  {v}")

    print("Expired vulnerabilities:")
    for v in VulnerabilityService.list_expired_vulnerabilities():
        print(f"  {v}")

    print("\n===== 10) Averages and priorities =====\n")
    print(f"Average open score of srv-01: {VulnerabilityService.calculate_average_severity_score_of('srv-01')}")
    print(f"Assets by priority: {VulnerabilityService.prioritize()}")

    print("\n===== 11) Polymorphism: same call, different behaviour =====\n")
    for v in vulnerabilities[:9]:
        print(f"{v.vuln_id} ({type(v).__name__}) fix in {v.default_fix_days()} day(s): {v.fix_advice()}")

    print("\n===== 12) Summary report =====\n")
    report = VulnerabilityService.summary_report()
    print(f"Total    : {report['total']}")
    print(f"Expired  : {report['expired']}")
    print(f"By status: {report['by_status']}")
    print(f"By level : {report['by_level']}")


if __name__ == "__main__":
    run_demo()