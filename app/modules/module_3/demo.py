from datetime import datetime, timedelta, timezone

from modul_3.implementation import (
    IncidentManagementService,
    MalwareIncident,
    PhishingIncident,
    UnauthorizedAccessIncident,
)
from modul_3.repository import IncidentRepository


def main() -> None:
    repo = IncidentRepository()
    service = IncidentManagementService(repo)

    base_time = datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)

    inc1 = MalwareIncident(
        incident_id="INC-301",
        asset_id="SRV-DB-01",
        description="Veritabani sunucusunda supheli binary tespit edildi.",
        malware_family="lockbit_sim",
        file_hash="a" * 64,
        priority="high",
        opened_at=base_time,
        status="investigating",
    )
    inc1.calculate_priority(asset_criticality="critical")

    inc2 = PhishingIncident(
        incident_id="INC-302",
        asset_id="MAIL-GW-01",
        description="Sahte parola sifirlama e-postasi raporlandi.",
        sender_email="alert@suspicious-domain.example",
        target_url="https://login-check.example/reset",
        priority="low",
        opened_at=base_time + timedelta(hours=1),
        status="new",
    )
    inc2.calculate_priority(asset_criticality="medium")

    inc3 = UnauthorizedAccessIncident(
        incident_id="INC-303",
        asset_id="VPN-GW-01",
        description="Dis IP adresinden coklu basarisiz oturum denemesi.",
        source_ip="198.51.100.42",
        failed_attempts=6,
        priority="high",
        opened_at=base_time + timedelta(hours=2),
        status="investigating",
    )
    inc3.calculate_priority(asset_criticality="high")

    for inc in (inc1, inc2, inc3):
        service.register_incident(inc)

    print("--- Cok Bicimli Tehdit Vektorleri ---")
    for inc in repo.list_all():
        info = inc.classify_threat_vector()
        print(
            f"[{inc.incident_id}] {info['vector']} -> {info['recommended_action']} | Oncelik: {inc.priority}"
        )

    service.change_status(
        "INC-301",
        "closed",
        closed_at=base_time + timedelta(hours=5),
    )

    print("--- Durum ve Istatistik Ozeti ---")
    print("Acik olay sayisi:", len(service.get_open_incidents()))
    print("Ture gore dagilim:", service.count_by_type())
    print("Ortalama kapanma suresi (saat):", service.average_resolution_hours())
    print("High oncelikli olaylar:", [i.incident_id for i in service.incidents_by_priority("high")])
    print("Critical oncelikli olaylar:", [i.incident_id for i in service.incidents_by_priority("critical")])

    try:
        service.change_status("INC-301", "investigating")
    except ValueError as exc:
        print("Beklenen istisna yakalandi:", exc)


if __name__ == "__main__":
    main()
