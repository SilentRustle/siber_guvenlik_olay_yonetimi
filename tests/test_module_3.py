import unittest
from datetime import datetime, timedelta, timezone

from modul_3.base import (
    IncidentBase,
    IncidentNotFoundError,
    InvalidIncidentDataError,
    InvalidStateTransitionError,
)
from modul_3.implementation import (
    IncidentManagementService,
    MalwareIncident,
    PhishingIncident,
    UnauthorizedAccessIncident,
)
from modul_3.repository import IncidentRepository


# Olay Yönetim Modülü için kapsamlı birim test takımıdır.
class TestModul3IncidentManagement(unittest.TestCase):
    # Her test öncesinde örnek önbellek repository ve servis nesnelerini hazırlar.
    def setUp(self) -> None:
        self.base_time = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
        self.repo = IncidentRepository()
        self.service = IncidentManagementService(self.repo)
        self.malware = MalwareIncident(
            incident_id="INC-301",
            asset_id="AST-001",
            description="Tespit edilen zararli ikili dosya",
            file_hash="e3b0c44298fc1c149afbf4c8996fb924",
            malware_family="lockbit-sim",
            priority="high",
            opened_at=self.base_time,
        )
        self.phishing = PhishingIncident(
            incident_id="INC-302",
            asset_id="AST-002",
            description="Supheli kimlik avi e-postasi",
            sender_address="hr-notice@fake-domain.example",
            phishing_channel="email",
            priority="medium",
            opened_at=self.base_time + timedelta(hours=1),
        )
        self.unauth = UnauthorizedAccessIncident(
            incident_id="INC-303",
            asset_id="AST-003",
            description="Yetkisiz SSH oturum girisimi",
            source_ip="203.0.113.15",
            target_account="admin_ops",
            priority="high",
            opened_at=self.base_time + timedelta(hours=2),
        )

    # Olay oluşturma ve geçersiz tip/değer doğrulamalarını test eder.
    def test_validation_type_and_value_errors(self) -> None:
        self.assertEqual(self.malware.incident_id, "INC-301")
        self.assertEqual(self.malware.asset_id, "AST-001")
        self.assertEqual(self.malware.status, "new")
        self.assertTrue(self.malware.is_open())
        self.assertEqual(
            PhishingIncident.extract_domain(self.phishing.sender_address),
            "fake-domain.example",
        )
        self.assertTrue(MalwareIncident.is_valid_hex_hash(self.malware.file_hash))
        self.assertFalse(MalwareIncident.is_valid_hex_hash("not_hex_!@#"))
        self.assertTrue(UnauthorizedAccessIncident.is_valid_ipv4("192.168.1.10"))
        self.assertFalse(UnauthorizedAccessIncident.is_valid_ipv4("192.168.01.10"))

        with self.assertRaises(TypeError):
            MalwareIncident(
                incident_id=123,  # type: ignore[arg-type]
                asset_id="AST-001",
                description="Gecersiz tip kimlik",
                malware_family="sim",
                file_hash="a" * 32,
            )
        with self.assertRaises(InvalidIncidentDataError):
            MalwareIncident(
                incident_id="",
                asset_id="AST-001",
                description="Bos kimlik",
                malware_family="sim",
                file_hash="12345678",
            )
        with self.assertRaises(InvalidIncidentDataError):
            PhishingIncident(
                incident_id="INC-310",
                asset_id="AST-001",
                description="Gecersiz e-posta",
                sender_address="gecersiz-adres",
            )
        with self.assertRaises(InvalidIncidentDataError):
            UnauthorizedAccessIncident(
                incident_id="INC-311",
                asset_id="AST-001",
                description="Gecersiz IP",
                source_ip="999.999.1.1",
            )

    # Servis başlatılırken geçersiz repository tipinin reddedilmesini test eder.
    def test_service_invalid_repository_type(self) -> None:
        with self.assertRaises(TypeError):
            IncidentManagementService("not_a_repo")  # type: ignore[arg-type]

    # Geçerli durum geçişlerini, kapanışı ve kapalı olayın değiştirilememesini test eder.
    def test_state_transition_and_closed_immutability(self) -> None:
        self.service.create_incident(self.malware)
        self.service.update_status("INC-301", "investigating")
        self.assertEqual(self.malware.status, "investigating")
        self.service.update_status("INC-301", "contained")
        self.assertEqual(self.malware.status, "contained")
        close_dt = self.base_time + timedelta(hours=4)
        self.service.update_status("INC-301", "closed", closed_at=close_dt)
        self.assertEqual(self.malware.status, "closed")
        self.assertFalse(self.malware.is_open())
        self.assertEqual(self.malware.closed_at, close_dt)
        self.assertEqual(self.malware.elapsed_hours(), 4.0)

        with self.assertRaises(InvalidStateTransitionError):
            self.service.update_status("INC-301", "investigating")

        self.service.create_incident(self.phishing)
        with self.assertRaises(InvalidStateTransitionError):
            self.phishing.status = "investigating"
            self.phishing.status = "new"

    # Alt sınıflarda varlık kritikliğine göre çok biçimli öncelik hesabını test eder.
    def test_polymorphic_classification_and_priority(self) -> None:
        incidents: list[IncidentBase] = [self.malware, self.phishing, self.unauth]
        criticalities = ["critical", "low", "high"]
        results = [
            inc.calculate_priority(crit) for inc, crit in zip(incidents, criticalities)
        ]
        self.assertEqual(results, ["critical", "low", "high"])
        self.assertEqual(self.malware.priority, "critical")
        self.assertEqual(self.phishing.priority, "low")
        self.assertEqual(self.unauth.priority, "high")

        vectors = [inc.classify_threat_vector()["vector"] for inc in incidents]
        self.assertEqual(vectors, ["malware", "phishing", "unauthorized_access"])

        self.service.create_incident(self.phishing)
        updated_prio = self.service.calculate_incident_priority("INC-302", "critical")
        self.assertEqual(updated_prio, "medium")

    # Önbellek (liste) repository ekleme, bulma, filtreleme ve silme işlemlerini test eder.
    def test_repository_cache_operations(self) -> None:
        self.service.create_incident(self.malware, asset_criticality="critical")
        self.service.create_incident(self.phishing, asset_criticality="low")
        self.service.create_incident(self.unauth, asset_criticality="medium")
        self.assertEqual(self.repo.count(), 3)

        found = self.repo.get_by_id("INC-302")
        self.assertEqual(found.sender_address, "hr-notice@fake-domain.example")

        with self.assertRaises(InvalidIncidentDataError):
            self.repo.add(self.malware)
        with self.assertRaises(IncidentNotFoundError):
            self.repo.get_by_id("INC-999")

        self.assertEqual(len(self.repo.filter_by_status("new")), 3)
        self.assertEqual(len(self.repo.filter_by_asset("AST-001")), 1)
        critical_items = self.repo.filter_by_priority("critical")
        self.assertEqual([x.incident_id for x in critical_items], ["INC-301"])

        removed = self.repo.remove("INC-303")
        self.assertEqual(removed.incident_id, "INC-303")
        self.assertEqual(self.repo.count(), 2)

        self.repo.clear()
        self.assertEqual(self.repo.count(), 0)

    # Servis istatistiklerini, ortalama kapanma süresini ve son 7 gün filtresini test eder.
    def test_repository_crud_and_service_metrics(self) -> None:
        self.service.create_incident(self.malware)
        self.service.create_incident(self.phishing)
        self.service.create_incident(self.unauth)

        stats = self.service.get_statistics_by_type()
        self.assertEqual(
            stats,
            {
                "MalwareIncident": 1,
                "PhishingIncident": 1,
                "UnauthorizedAccessIncident": 1,
            },
        )
        self.assertEqual(len(self.service.list_open_incidents()), 3)
        self.assertEqual(self.service.calculate_average_resolution_hours(), 0.0)

        self.service.update_status("INC-301", "investigating")
        self.service.update_status(
            "INC-301", "closed", closed_at=self.base_time + timedelta(hours=3)
        )
        self.service.update_status("INC-303", "investigating")
        self.service.update_status(
            "INC-303", "closed", closed_at=self.base_time + timedelta(hours=7)
        )

        self.assertEqual(len(self.service.list_open_incidents()), 1)
        self.assertEqual(self.service.calculate_average_resolution_hours(), 4.0)

        recent = self.service.get_recent_incidents(
            days=7, reference_time=self.base_time + timedelta(days=2)
        )
        self.assertEqual(len(recent), 3)

        old_incident = MalwareIncident(
            incident_id="INC-OLD",
            asset_id="AST-001",
            description="Eski kayit",
            malware_family="old-sim",
            file_hash="abcdef12345678901234567890abcdef",
            opened_at=self.base_time - timedelta(days=15),
        )
        self.service.create_incident(old_incident)
        recent_after_old = self.service.get_recent_incidents(
            days=7, reference_time=self.base_time + timedelta(days=1)
        )
        self.assertNotIn(old_incident, recent_after_old)


if __name__ == "__main__":
    unittest.main()
