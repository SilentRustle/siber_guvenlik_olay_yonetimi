import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from modul_3.implementation import (
    IncidentManagementService,
    MalwareIncident,
    PhishingIncident,
    UnauthorizedAccessIncident,
)
from modul_3.repository import IncidentRepository


class TestModul3IncidentManagement(unittest.TestCase):
    def setUp(self) -> None:
        self.repo = IncidentRepository()
        self.service = IncidentManagementService(self.repo)
        self.t0 = datetime(2026, 11, 1, 8, 0, tzinfo=timezone.utc)

        self.malware = MalwareIncident(
            incident_id="INC-101",
            asset_id="ASSET-10",
            description="Trojan tespit edildi",
            malware_family="emotet_test",
            file_hash="0123456789abcdef" * 4,
            priority="high",
            opened_at=self.t0,
        )
        self.phishing = PhishingIncident(
            incident_id="INC-102",
            asset_id="ASSET-20",
            description="Kimlik avi baglantisi iceren e-posta",
            sender_email="attacker@example.com",
            target_url="https://phish.example.com",
            priority="medium",
            opened_at=self.t0 + timedelta(hours=1),
        )
        self.unauth = UnauthorizedAccessIncident(
            incident_id="INC-103",
            asset_id="ASSET-30",
            description="SSH brute-force girisimi",
            source_ip="203.0.113.15",
            failed_attempts=5,
            priority="medium",
            opened_at=self.t0 + timedelta(hours=2),
        )

    def test_polymorphic_classification_and_priority(self) -> None:
        self.assertEqual(self.malware.calculate_priority("critical"), "critical")
        self.assertEqual(self.phishing.calculate_priority("high"), "high")
        self.assertEqual(self.unauth.calculate_priority("high"), "high")

        vectors = [
            inc.classify_threat_vector()["vector"]
            for inc in (self.malware, self.phishing, self.unauth)
        ]
        self.assertEqual(vectors, ["malware", "phishing", "unauthorized_access"])

    def test_validation_type_and_value_errors(self) -> None:
        with self.assertRaises(TypeError):
            MalwareIncident(
                incident_id=123,  # type: ignore[arg-type]
                asset_id="ASSET-10",
                description="Test",
                malware_family="fam",
                file_hash="a" * 32,
            )

        with self.assertRaises(ValueError):
            self.malware.file_hash = "gecersiz_hash"

        with self.assertRaises(ValueError):
            self.phishing.sender_email = "hatali-eposta"

        with self.assertRaises(ValueError):
            self.unauth.source_ip = "999.999.999.999"

        with self.assertRaises(TypeError):
            self.unauth.failed_attempts = "5"  # type: ignore[assignment]

        with self.assertRaises(ValueError):
            self.unauth.failed_attempts = 0

    def test_state_transition_and_closed_immutability(self) -> None:
        self.service.register_incident(self.malware)
        self.service.change_status(
            "INC-101",
            "closed",
            closed_at=self.t0 + timedelta(hours=4),
        )
        self.assertFalse(self.malware.is_open())
        self.assertEqual(self.malware.elapsed_hours(), 4.0)

        with self.assertRaises(ValueError):
            self.service.change_status("INC-101", "investigating")

    def test_repository_crud_and_service_metrics(self) -> None:
        for inc in (self.malware, self.phishing, self.unauth):
            self.service.register_incident(inc)

        with self.assertRaises(ValueError):
            self.service.register_incident(self.malware)

        self.service.change_status(
            "INC-101",
            "closed",
            closed_at=self.t0 + timedelta(hours=3),
        )
        self.service.change_status(
            "INC-102",
            "closed",
            closed_at=self.t0 + timedelta(hours=6),
        )

        self.assertEqual(len(self.service.get_open_incidents()), 1)
        self.assertEqual(
            self.service.count_by_type(),
            {
                "MalwareIncident": 1,
                "PhishingIncident": 1,
                "UnauthorizedAccessIncident": 1,
            },
        )
        self.assertEqual(self.service.average_resolution_hours(), 4.0)

        self.repo.remove("INC-103")
        self.assertEqual(self.repo.count(), 2)
        with self.assertRaises(ValueError):
            self.repo.get("INC-103")

    def test_json_save_and_load_roundtrip(self) -> None:
        for inc in (self.malware, self.phishing, self.unauth):
            self.repo.add(inc)

        registry = {
            "MalwareIncident": MalwareIncident,
            "PhishingIncident": PhishingIncident,
            "UnauthorizedAccessIncident": UnauthorizedAccessIncident,
        }

        with tempfile.TemporaryDirectory() as tmp_dir:
            file_path = Path(tmp_dir) / "incidents.json"
            self.repo.save_to_file(file_path)
            loaded = IncidentRepository.load_from_file(file_path, registry)

        self.assertEqual(loaded.count(), 3)
        self.assertEqual(loaded.get("INC-102").sender_email, "attacker@example.com")

    def test_service_invalid_repository_type(self) -> None:
        with self.assertRaises(TypeError):
            IncidentManagementService("not_a_repo")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
