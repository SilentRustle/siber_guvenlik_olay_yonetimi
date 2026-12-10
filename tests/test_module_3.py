import unittest
from datetime import datetime, timedelta, timezone

from app.modules.module_3.base import (
    IncidentBase,
    IncidentNotFoundError,
    InvalidIncidentDataError,
    InvalidStateTransitionError,
)
from app.modules.module_3.implementations import (
    IncidentManagementService,
    MalwareIncident,
    PhishingIncident,
    UnauthorizedAccessIncident,
)
from app.modules.module_3.repository import IncidentRepository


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

    # Olay oluşturma sırasında geçersiz tip/değer girişlerinde fırlatılan istisnaları test eder.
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
                incident_id=123, 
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
            IncidentManagementService("not_a_repo") 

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

    # Zaman dilimi normalizasyonunu ve açılışta kapalı başlatma davranışını test eder.
    def test_datetime_normalization_and_initial_closed_state(self) -> None:
        naive_dt = datetime(2026, 11, 20, 12, 30, 0)
        tr_tz = timezone(timedelta(hours=3))
        aware_tr_dt = datetime(2026, 11, 20, 15, 30, 0, tzinfo=tr_tz)

        inc_naive = MalwareIncident(
            incident_id="INC-401",
            asset_id="AST-010",
            description="Naive tarih testi",
            malware_family="trojan_x",
            file_hash="b" * 40,
            opened_at=naive_dt,
        )
        inc_aware = MalwareIncident(
            incident_id="INC-402",
            asset_id="AST-011",
            description="Farkli saat dilimi testi",
            malware_family="trojan_y",
            file_hash="c" * 64,
            status="closed",
            opened_at=aware_tr_dt,
        )
        self.assertEqual(inc_naive.opened_at.tzinfo, timezone.utc)
        self.assertEqual(inc_aware.opened_at, datetime(2026, 11, 20, 12, 30, 0, tzinfo=timezone.utc))
        self.assertEqual(inc_aware.closed_at, inc_aware.opened_at)
        self.assertFalse(inc_aware.is_open())

        with self.assertRaises(InvalidIncidentDataError):
            MalwareIncident(
                incident_id="INC-403",
                asset_id="AST-012",
                description="Gecersiz tarih tipi",
                malware_family="trojan_z",
                file_hash="d" * 32,
                opened_at="2026-11-20", 
            )

    # Kapsülleme setter doğrulamalarını ve beyaz boşluk temizliğini test eder.
    def test_property_setters_and_whitespace_trimming(self) -> None:
        self.malware.incident_id = "  INC-301-UPD  "
        self.malware.asset_id = "  AST-999  "
        self.malware.description = "  Guncellenmis olay aciklamasi  "
        self.malware.priority = "  CRITICAL  "
        self.assertEqual(self.malware.incident_id, "INC-301-UPD")
        self.assertEqual(self.malware.asset_id, "AST-999")
        self.assertEqual(self.malware.description, "Guncellenmis olay aciklamasi")
        self.assertEqual(self.malware.priority, "critical")

        with self.assertRaises(InvalidIncidentDataError):
            self.malware.description = "    "
        with self.assertRaises(InvalidIncidentDataError):
            self.malware.priority = "urgent"

    # İzolasyondan incelemeye dönüş ve hatalı kapanış saati kurallarını test eder.
    def test_contained_reinvestigation_and_invalid_close_time(self) -> None:
        self.service.create_incident(self.unauth)
        self.unauth.status = "contained"
        self.assertEqual(self.unauth.status, "contained")
        self.unauth.status = "investigating"
        self.assertEqual(self.unauth.status, "investigating")

        with self.assertRaises(InvalidStateTransitionError):
            self.malware.change_status("closed")

        with self.assertRaises(InvalidIncidentDataError):
            self.unauth.change_status("closed", closed_at=self.base_time - timedelta(hours=5))

        with self.assertRaises(InvalidIncidentDataError):
            self.unauth.change_status("unknown_state")

    # Açık olaylarda referans zamana göre geçen süre hesabını test eder.
    def test_elapsed_hours_with_reference_time(self) -> None:
        ref_later = self.base_time + timedelta(hours=5, minutes=30)
        ref_earlier = self.base_time - timedelta(hours=2)
        self.assertEqual(self.malware.elapsed_hours(reference_time=ref_later), 5.5)
        self.assertEqual(self.malware.elapsed_hours(reference_time=ref_earlier), 0.0)

    # Zararlı yazılım ailesi bonus puanını ve hash uzunluk varyasyonlarını test eder.
    def test_malware_hash_lengths_and_ransomware_bonus(self) -> None:
        self.assertTrue(MalwareIncident.is_valid_hex_hash("A" * 32))
        self.assertTrue(MalwareIncident.is_valid_hex_hash("b" * 40))
        self.assertTrue(MalwareIncident.is_valid_hex_hash("0123456789abcdef" * 4))
        self.assertFalse(MalwareIncident.is_valid_hex_hash("a" * 31))
        self.assertFalse(MalwareIncident.is_valid_hex_hash(123456))  

        regular_mw = MalwareIncident(
            incident_id="INC-410",
            asset_id="WS-01",
            description="Standart adware tespiti",
            malware_family="adware_gen",
            file_hash="F" * 32,
            priority="low",
        )
        self.assertEqual(regular_mw.file_hash, "f" * 32)
        self.assertEqual(regular_mw.calculate_priority("medium"), "medium")

        ransom_mw = MalwareIncident(
            incident_id="INC-411",
            asset_id="WS-02",
            description="Fidye yazilimi tespiti",
            malware_family="BlackCat_Ransom",
            file_hash="E" * 64,
            priority="medium",
        )
        self.assertEqual(ransom_mw.calculate_priority("high"), "high")
        self.assertEqual(ransom_mw.classify_threat_vector()["recommended_action"], "isolate_host_and_quarantine_binary")

    # Oltalama URL doğrulamasını, kanal seçeneklerini ve bağlantı bonus puanını test eder.
    def test_phishing_url_channels_and_priority_bonus(self) -> None:
        sms_phish = PhishingIncident(
            incident_id="INC-420",
            asset_id="MOB-01",
            description="SMS oltalama baglantisi",
            sender_address="uyari@banka-onay.example",
            target_url="https://banka-onay.example/giris",
            phishing_channel="SMS",
            priority="medium",
        )
        self.assertEqual(sms_phish.phishing_channel, "sms")
        self.assertEqual(sms_phish.calculate_priority("high"), "high")
        self.assertFalse(PhishingIncident.is_valid_email("kullanici@alan.a"))
        self.assertFalse(PhishingIncident.is_valid_email("iki@@alan.com"))
        self.assertFalse(PhishingIncident.is_valid_email("bosluk lu@alan.com"))

        with self.assertRaises(InvalidIncidentDataError):
            PhishingIncident.extract_domain("gecersiz-alan-adi")
        with self.assertRaises(InvalidIncidentDataError):
            sms_phish.target_url = "ftp://gecersiz-protokol.example"
        with self.assertRaises(InvalidIncidentDataError):
            sms_phish.phishing_channel = "fax"

    # Yetkisiz erişimde deneme eşiği ve ayrıcalıklı hesap risk puanını test eder.
    def test_unauthorized_access_thresholds_and_validation(self) -> None:
        brute_root = UnauthorizedAccessIncident(
            incident_id="INC-430",
            asset_id="SRV-LINUX-01",
            description="Root hesabina yogun kaba kuvvet saldirisi",
            source_ip="198.51.100.77",
            failed_attempts=8,
            target_account="root",
            priority="medium",
        )
        self.assertEqual(brute_root.calculate_priority("high"), "high")
        self.assertFalse(UnauthorizedAccessIncident.is_valid_ipv4("256.10.10.1"))
        self.assertFalse(UnauthorizedAccessIncident.is_valid_ipv4("10.0.1"))
        self.assertFalse(UnauthorizedAccessIncident.is_valid_ipv4(None))

        with self.assertRaises(InvalidIncidentDataError):
            brute_root.failed_attempts = True 
        with self.assertRaises(InvalidIncidentDataError):
            brute_root.failed_attempts = 0

    # Tüm alt sınıfların sözlük dönüşümü ve metin temsili çıktılarını test eder.
    def test_serialization_to_dict_and_repr(self) -> None:
        mw_dict = self.malware.to_dict()
        ph_dict = self.phishing.to_dict()
        ua_dict = self.unauth.to_dict()

        self.assertEqual(mw_dict["type"], "MalwareIncident")
        self.assertEqual(mw_dict["file_hash"], self.malware.file_hash)
        self.assertIsNone(mw_dict["closed_at"])
        self.assertEqual(ph_dict["phishing_channel"], "email")
        self.assertEqual(ua_dict["source_ip"], "203.0.113.15")
        self.assertIn("INC-301", repr(self.malware))
        self.assertIn("AST-002", repr(self.phishing))

    # Depo katmanında geçersiz sorgular ve liste kopya güvenliğini test eder.
    def test_repository_invalid_queries_and_copy_isolation(self) -> None:
        self.service.create_incident(self.malware)
        snapshot = self.repo.list_all()
        snapshot.clear()
        self.assertEqual(self.repo.count(), 1)

        with self.assertRaises(InvalidIncidentDataError):
            self.repo.add("gecersiz_nesne")  
        with self.assertRaises(InvalidIncidentDataError):
            self.repo.get("   ")
        with self.assertRaises(InvalidIncidentDataError):
            self.repo.get(100)  # type: ignore[arg-type]
        with self.assertRaises(InvalidIncidentDataError):
            self.repo.filter_by_status("invalid_status")
        with self.assertRaises(InvalidIncidentDataError):
            self.repo.filter_by_priority("invalid_priority")
        with self.assertRaises(InvalidIncidentDataError):
            self.repo.filter_by_asset("")

    # Servis katmanında hatalı parametre kontrollerini test eder.
    def test_service_guard_clauses(self) -> None:
        with self.assertRaises(InvalidIncidentDataError):
            self.service.create_incident("not_an_incident")  
        with self.assertRaises(InvalidIncidentDataError):
            self.service.get_recent_incidents(days=-1)
        with self.assertRaises(InvalidIncidentDataError):
            self.service.get_recent_incidents(days=True) 

    # Risk puanı eşik sınırlarını ve geçersiz varlık kritikliği doğrulamalarını test eder.
    def test_priority_score_boundaries_and_invalid_criticality(self) -> None:
        self.assertEqual(IncidentBase._score_to_priority(1), "low")
        self.assertEqual(IncidentBase._score_to_priority(4), "medium")
        self.assertEqual(IncidentBase._score_to_priority(7), "high")
        self.assertEqual(IncidentBase._score_to_priority(12), "critical")

        low_phish = PhishingIncident(
            incident_id="INC-440",
            asset_id="AST-040",
            description="Baglantisiz dusuk riskli oltalama",
            sender_address="info@test-phish.example",
            target_url=None,
            priority="low",
        )
        self.assertEqual(low_phish.calculate_priority("low"), "low")

        with self.assertRaises(InvalidIncidentDataError):
            low_phish.calculate_priority("extreme")
        with self.assertRaises(InvalidIncidentDataError):
            self.malware.calculate_priority(123)  

    # Servis ve depo katmanında bulunmayan kayıtlar için IncidentNotFoundError fırlatılmasını test eder.
    def test_not_found_errors_across_service_and_repository(self) -> None:
        self.service.create_incident(self.malware)

        with self.assertRaises(IncidentNotFoundError):
            self.service.update_status("INC-404", "investigating")
        with self.assertRaises(IncidentNotFoundError):
            self.service.calculate_incident_priority("INC-404", "high")
        with self.assertRaises(IncidentNotFoundError):
            self.repo.remove("INC-404")
        with self.assertRaises(InvalidIncidentDataError):
            self.repo.get("")

if __name__ == "__main__":
    unittest.main()
