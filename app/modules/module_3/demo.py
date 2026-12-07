from datetime import datetime, timedelta, timezone

from .base import (
    IncidentBase,
    IncidentError,
    IncidentNotFoundError,
    InvalidIncidentDataError,
    InvalidStateTransitionError,
)
from .implementation import (
    IncidentManagementService,
    MalwareIncident,
    PhishingIncident,
    UnauthorizedAccessIncident,
)
from .repository import IncidentRepository


# Bölüm başlıklarını düzenli konsol çıktısı olarak yazdırır.
def print_section(title: str) -> None:
    border = "=" * 72
    print(f"\n{border}")
    print(f" {title}")
    print(f"{border}")


# Verilen varlık kritiklik haritasına göre örnek olay senaryolarını oluşturur.
def build_sample_incidents(base_time: datetime) -> list[tuple[IncidentBase, str]]:
    inc_301 = MalwareIncident(
        incident_id="INC-301",
        asset_id="SRV-DB-01",
        description="Ana veritabani sunucusunda sifreleme davranisi gosteren ikili dosya.",
        malware_family="lockbit_sim",
        file_hash="a" * 64,
        priority="high",
        opened_at=base_time,
    )
    inc_302 = PhishingIncident(
        incident_id="INC-302",
        asset_id="MAIL-GW-01",
        description="Insan kaynaklari taklit edilerek gonderilen sahte parola sifirlama iletisi.",
        sender_address="hr-update@fake-portal.example",
        target_url="https://login-verify.example/reset",
        phishing_channel="email",
        priority="low",
        opened_at=base_time + timedelta(hours=1),
    )
    inc_303 = UnauthorizedAccessIncident(
        incident_id="INC-303",
        asset_id="VPN-GW-01",
        description="Yurt disi IP blogundan yonetici VPN hesabina kaba kuvvet denemesi.",
        source_ip="198.51.100.42",
        failed_attempts=7,
        target_account="vpn_admin",
        priority="high",
        opened_at=base_time + timedelta(hours=2),
    )
    inc_304 = MalwareIncident(
        incident_id="INC-304",
        asset_id="WS-FIN-14",
        description="Finans departmani is istasyonunda bellek ici trojan imzasi.",
        malware_family="emotet_sim",
        file_hash="e3b0c44298fc1c149afbf4c8996fb924",
        priority="medium",
        opened_at=base_time + timedelta(hours=3),
    )
    inc_305 = PhishingIncident(
        incident_id="INC-305",
        asset_id="MOB-EXEC-02",
        description="Yonetici hattina gonderilen sahte kargo takip SMS baglantisi.",
        sender_address="bildirim@kargo-onay.example",
        target_url=None,
        phishing_channel="sms",
        priority="medium",
        opened_at=base_time + timedelta(hours=5),
    )
    inc_306 = UnauthorizedAccessIncident(
        incident_id="INC-306",
        asset_id="SRV-APP-03",
        description="Uygulama sunucusu SSH servisine mesai disi yetkisiz erisim girisimi.",
        source_ip="203.0.113.88",
        failed_attempts=3,
        target_account="deploy_srv",
        priority="low",
        opened_at=base_time - timedelta(days=10),
    )
    return [
        (inc_301, "critical"),
        (inc_302, "medium"),
        (inc_303, "high"),
        (inc_304, "high"),
        (inc_305, "critical"),
        (inc_306, "low"),
    ]


# Çok biçimli listedeki tüm olayların tehdit vektörü ve öncelik analizini gösterir.
def display_polymorphic_threat_report(incidents: list[IncidentBase]) -> None:
    print_section("1. COK BICIMLI (POLYMORPHIC) TEHDIT SINIFLANDIRMA RAPORU")
    for item in incidents:
        classification = item.classify_threat_vector()
        vector_name = classification["vector"].upper()
        action = classification["recommended_action"]
        print(
            f"[{item.incident_id}] Varlik: {item.asset_id:<11} | "
            f"Vektor: {vector_name:<19} | Oncelik: {item.priority:<8} | "
            f"Onerilen Aksiyon: {action}"
        )


# Olay yaşam döngüsü durum geçişlerini ve kapatma sürelerini simüle eder.
def simulate_lifecycle_workflows(service: IncidentManagementService, base_time: datetime) -> None:
    print_section("2. OLAY YASAM DONGUSU VE MUDAHALE SURECI SIMULASYONU")
    service.update_status("INC-301", "investigating")
    service.update_status("INC-301", "contained")
    service.update_status("INC-301", "closed", closed_at=base_time + timedelta(hours=4))
    print("INC-301 -> new -> investigating -> contained -> closed (4.0 saatte kapatildi)")

    service.update_status("INC-302", "investigating")
    service.update_status("INC-302", "closed", closed_at=base_time + timedelta(hours=3))
    print("INC-302 -> new -> investigating -> closed (2.0 saatte kapatildi)")

    service.update_status("INC-303", "investigating")
    service.update_status("INC-303", "contained")
    print("INC-303 -> new -> investigating -> contained (izole edildi, izleme suruyor)")

    service.update_status("INC-304", "investigating")
    print("INC-304 -> new -> investigating (zararli bellek analizi devam ediyor)")


# Önbellek listesi üzerindeki filtreleme ve temel depo işlemlerini doğrular.
def demonstrate_repository_and_persistence(repo: IncidentRepository) -> None:
    print_section("3. ONBELLEK (LISTE) REPOSITORY FILTRELEME DOGRULAMASI")
    critical_list = [i.incident_id for i in repo.filter_by_priority("critical")]
    high_list = [i.incident_id for i in repo.filter_by_priority("high")]
    investigating_list = [i.incident_id for i in repo.filter_by_status("investigating")]
    closed_list = [i.incident_id for i in repo.filter_by_status("closed")]
    db_asset_list = [i.incident_id for i in repo.filter_by_asset("SRV-DB-01")]

    print(f"Toplam Onbellek Kaydi      : {repo.count()} olay")
    print(f"Critical Oncelikli Olaylar : {critical_list}")
    print(f"High Oncelikli Olaylar     : {high_list}")
    print(f"Incelenen (investigating)  : {investigating_list}")
    print(f"Kapatilan (closed)         : {closed_list}")
    print(f"SRV-DB-01 Varlik Olaylari  : {db_asset_list}")
    found_item = repo.get_by_id("INC-303")
    print(f"ID ile Bulunan Kayit       : {found_item.incident_id} ({found_item.asset_id})")


# Servis katmanı analitiğini ve son 7 günlük olay sorgusunu ekrana basar.
def display_service_analytics(service: IncidentManagementService, base_time: datetime) -> None:
    print_section("4. SOC SERVIS ANALITIGI VE ZAMAN BAZLI ISTATISTIKLER")
    open_ids = [item.incident_id for item in service.list_open_incidents()]
    type_stats = service.get_statistics_by_type()
    avg_hours = service.calculate_average_resolution_hours()
    recent_7d = service.get_recent_incidents(days=7, reference_time=base_time + timedelta(days=1))
    recent_ids = [item.incident_id for item in recent_7d]

    print(f"Acik Olay Sayisi           : {len(open_ids)} -> {open_ids}")
    print(f"Ture Gore Olay Dagilimi    : {type_stats}")
    print(f"Ortalama Kapanma Suresi    : {avg_hours} saat")
    print(f"Son 7 Gundeki Olaylar      : {recent_ids} (INC-306 10 gun once acildigi icin haric)")
    domain = PhishingIncident.extract_domain("hr-update@fake-portal.example")
    print(f"Oltalama Alan Adi Analizi  : {domain}")


# Geçersiz girişleri ve kural ihlallerini yakalayarak hata yönetimini gösterir.
def demonstrate_error_handling(service: IncidentManagementService) -> None:
    print_section("5. HATA YONETIMI VE KURAL KORUMA TESTLERI")
    try:
        service.update_status("INC-301", "investigating")
    except InvalidStateTransitionError as exc:
        print(f"[YAKALANDI] Kapali olay degisikligi engellendi -> {exc}")

    try:
        UnauthorizedAccessIncident(
            incident_id="INC-ERR-IP",
            asset_id="FW-01",
            description="Hatali IP testi",
            source_ip="999.888.77.66",
        )
    except InvalidIncidentDataError as exc:
        print(f"[YAKALANDI] Gecersiz IP dogrulamasi calisti   -> {exc}")

    try:
        MalwareIncident(
            incident_id="INC-ERR-HASH",
            asset_id="SRV-09",
            description="Hatali hash testi",
            malware_family="test_fam",
            file_hash="gecersiz_ozet_metni",
        )
    except InvalidIncidentDataError as exc:
        print(f"[YAKALANDI] Gecersiz hash dogrulamasi calisti -> {exc}")

    try:
        service.repository.get_by_id("INC-999")
    except IncidentNotFoundError as exc:
        print(f"[YAKALANDI] Olmayan kayit sorgusu engellendi -> {exc}")


# Olay Yönetim Modülü uçtan uca demo akışını çalıştırır.
def main() -> None:
    repo = IncidentRepository()
    service = IncidentManagementService(repo)
    base_time = datetime(2026, 11, 20, 10, 0, tzinfo=timezone.utc)

    for incident, asset_crit in build_sample_incidents(base_time):
        service.create_incident(incident, asset_criticality=asset_crit)

    display_polymorphic_threat_report(repo.list_all())
    simulate_lifecycle_workflows(service, base_time)
    demonstrate_repository_and_persistence(repo)
    display_service_analytics(service, base_time)
    demonstrate_error_handling(service)
from datetime import datetime, timedelta, timezone

from .base import (
    IncidentBase,
    IncidentError,
    IncidentNotFoundError,
    InvalidIncidentDataError,
    InvalidStateTransitionError,
)
from .implementation import (
    IncidentManagementService,
    MalwareIncident,
    PhishingIncident,
    UnauthorizedAccessIncident,
)
from .repository import IncidentRepository


# Bölüm başlıklarını düzenli konsol çıktısı olarak yazdırır.
def print_section(title: str) -> None:
    border = "=" * 72
    print(f"\n{border}")
    print(f" {title}")
    print(f"{border}")


# Verilen varlık kritiklik haritasına göre örnek olay senaryolarını oluşturur.
def build_sample_incidents(base_time: datetime) -> list[tuple[IncidentBase, str]]:
    inc_301 = MalwareIncident(
        incident_id="INC-301",
        asset_id="SRV-DB-01",
        description="Ana veritabani sunucusunda sifreleme davranisi gosteren ikili dosya.",
        malware_family="lockbit_sim",
        file_hash="a" * 64,
        priority="high",
        opened_at=base_time,
    )
    inc_302 = PhishingIncident(
        incident_id="INC-302",
        asset_id="MAIL-GW-01",
        description="Insan kaynaklari taklit edilerek gonderilen sahte parola sifirlama iletisi.",
        sender_address="hr-update@fake-portal.example",
        target_url="https://login-verify.example/reset",
        phishing_channel="email",
        priority="low",
        opened_at=base_time + timedelta(hours=1),
    )
    inc_303 = UnauthorizedAccessIncident(
        incident_id="INC-303",
        asset_id="VPN-GW-01",
        description="Yurt disi IP blogundan yonetici VPN hesabina kaba kuvvet denemesi.",
        source_ip="198.51.100.42",
        failed_attempts=7,
        target_account="vpn_admin",
        priority="high",
        opened_at=base_time + timedelta(hours=2),
    )
    inc_304 = MalwareIncident(
        incident_id="INC-304",
        asset_id="WS-FIN-14",
        description="Finans departmani is istasyonunda bellek ici trojan imzasi.",
        malware_family="emotet_sim",
        file_hash="e3b0c44298fc1c149afbf4c8996fb924",
        priority="medium",
        opened_at=base_time + timedelta(hours=3),
    )
    inc_305 = PhishingIncident(
        incident_id="INC-305",
        asset_id="MOB-EXEC-02",
        description="Yonetici hattina gonderilen sahte kargo takip SMS baglantisi.",
        sender_address="bildirim@kargo-onay.example",
        target_url=None,
        phishing_channel="sms",
        priority="medium",
        opened_at=base_time + timedelta(hours=5),
    )
    inc_306 = UnauthorizedAccessIncident(
        incident_id="INC-306",
        asset_id="SRV-APP-03",
        description="Uygulama sunucusu SSH servisine mesai disi yetkisiz erisim girisimi.",
        source_ip="203.0.113.88",
        failed_attempts=3,
        target_account="deploy_srv",
        priority="low",
        opened_at=base_time - timedelta(days=10),
    )
    return [
        (inc_301, "critical"),
        (inc_302, "medium"),
        (inc_303, "high"),
        (inc_304, "high"),
        (inc_305, "critical"),
        (inc_306, "low"),
    ]


# Çok biçimli listedeki tüm olayların tehdit vektörü ve öncelik analizini gösterir.
def display_polymorphic_threat_report(incidents: list[IncidentBase]) -> None:
    print_section("1. COK BICIMLI (POLYMORPHIC) TEHDIT SINIFLANDIRMA RAPORU")
    for item in incidents:
        classification = item.classify_threat_vector()
        vector_name = classification["vector"].upper()
        action = classification["recommended_action"]
        print(
            f"[{item.incident_id}] Varlik: {item.asset_id:<11} | "
            f"Vektor: {vector_name:<19} | Oncelik: {item.priority:<8} | "
            f"Onerilen Aksiyon: {action}"
        )


# Olay yaşam döngüsü durum geçişlerini ve kapatma sürelerini simüle eder.
def simulate_lifecycle_workflows(service: IncidentManagementService, base_time: datetime) -> None:
    print_section("2. OLAY YASAM DONGUSU VE MUDAHALE SURECI SIMULASYONU")
    service.update_status("INC-301", "investigating")
    service.update_status("INC-301", "contained")
    service.update_status("INC-301", "closed", closed_at=base_time + timedelta(hours=4))
    print("INC-301 -> new -> investigating -> contained -> closed (4.0 saatte kapatildi)")

    service.update_status("INC-302", "investigating")
    service.update_status("INC-302", "closed", closed_at=base_time + timedelta(hours=3))
    print("INC-302 -> new -> investigating -> closed (2.0 saatte kapatildi)")

    service.update_status("INC-303", "investigating")
    service.update_status("INC-303", "contained")
    print("INC-303 -> new -> investigating -> contained (izole edildi, izleme suruyor)")

    service.update_status("INC-304", "investigating")
    print("INC-304 -> new -> investigating (zararli bellek analizi devam ediyor)")


# Önbellek listesi üzerindeki filtreleme ve temel depo işlemlerini doğrular.
def demonstrate_repository_and_persistence(repo: IncidentRepository) -> None:
    print_section("3. ONBELLEK (LISTE) REPOSITORY FILTRELEME DOGRULAMASI")
    critical_list = [i.incident_id for i in repo.filter_by_priority("critical")]
    high_list = [i.incident_id for i in repo.filter_by_priority("high")]
    investigating_list = [i.incident_id for i in repo.filter_by_status("investigating")]
    closed_list = [i.incident_id for i in repo.filter_by_status("closed")]
    db_asset_list = [i.incident_id for i in repo.filter_by_asset("SRV-DB-01")]

    print(f"Toplam Onbellek Kaydi      : {repo.count()} olay")
    print(f"Critical Oncelikli Olaylar : {critical_list}")
    print(f"High Oncelikli Olaylar     : {high_list}")
    print(f"Incelenen (investigating)  : {investigating_list}")
    print(f"Kapatilan (closed)         : {closed_list}")
    print(f"SRV-DB-01 Varlik Olaylari  : {db_asset_list}")
    found_item = repo.get_by_id("INC-303")
    print(f"ID ile Bulunan Kayit       : {found_item.incident_id} ({found_item.asset_id})")


# Servis katmanı analitiğini ve son 7 günlük olay sorgusunu ekrana basar.
def display_service_analytics(service: IncidentManagementService, base_time: datetime) -> None:
    print_section("4. SOC SERVIS ANALITIGI VE ZAMAN BAZLI ISTATISTIKLER")
    open_ids = [item.incident_id for item in service.list_open_incidents()]
    type_stats = service.get_statistics_by_type()
    avg_hours = service.calculate_average_resolution_hours()
    recent_7d = service.get_recent_incidents(days=7, reference_time=base_time + timedelta(days=1))
    recent_ids = [item.incident_id for item in recent_7d]

    print(f"Acik Olay Sayisi           : {len(open_ids)} -> {open_ids}")
    print(f"Ture Gore Olay Dagilimi    : {type_stats}")
    print(f"Ortalama Kapanma Suresi    : {avg_hours} saat")
    print(f"Son 7 Gundeki Olaylar      : {recent_ids} (INC-306 10 gun once acildigi icin haric)")
    domain = PhishingIncident.extract_domain("hr-update@fake-portal.example")
    print(f"Oltalama Alan Adi Analizi  : {domain}")


# Geçersiz girişleri ve kural ihlallerini yakalayarak hata yönetimini gösterir.
def demonstrate_error_handling(service: IncidentManagementService) -> None:
    print_section("5. HATA YONETIMI VE KURAL KORUMA TESTLERI")
    try:
        service.update_status("INC-301", "investigating")
    except InvalidStateTransitionError as exc:
        print(f"[YAKALANDI] Kapali olay degisikligi engellendi -> {exc}")

    try:
        UnauthorizedAccessIncident(
            incident_id="INC-ERR-IP",
            asset_id="FW-01",
            description="Hatali IP testi",
            source_ip="999.888.77.66",
        )
    except InvalidIncidentDataError as exc:
        print(f"[YAKALANDI] Gecersiz IP dogrulamasi calisti   -> {exc}")

    try:
        MalwareIncident(
            incident_id="INC-ERR-HASH",
            asset_id="SRV-09",
            description="Hatali hash testi",
            malware_family="test_fam",
            file_hash="gecersiz_ozet_metni",
        )
    except InvalidIncidentDataError as exc:
        print(f"[YAKALANDI] Gecersiz hash dogrulamasi calisti -> {exc}")

    try:
        service.repository.get_by_id("INC-999")
    except IncidentNotFoundError as exc:
        print(f"[YAKALANDI] Olmayan kayit sorgusu engellendi -> {exc}")


# Olay Yönetim Modülü uçtan uca demo akışını çalıştırır.
def main() -> None:
    repo = IncidentRepository()
    service = IncidentManagementService(repo)
    base_time = datetime(2026, 11, 20, 10, 0, tzinfo=timezone.utc)

    for incident, asset_crit in build_sample_incidents(base_time):
        service.create_incident(incident, asset_criticality=asset_crit)

    display_polymorphic_threat_report(repo.list_all())
    simulate_lifecycle_workflows(service, base_time)
    demonstrate_repository_and_persistence(repo)
    display_service_analytics(service, base_time)
    demonstrate_error_handling(service)

    try:
        repo.remove("INC-306")
        print(f"\nArsiv Temizligi: INC-306 silindi. Guncel toplam olay sayisi: {repo.count()}")
    except IncidentError as exc:
        print(f"Beklenmeyen depo hatasi: {exc}")


if __name__ == "__main__":
    main()
