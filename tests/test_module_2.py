import unittest
from datetime import date, datetime, timedelta

from app.modules.module_2.base import VulnerabilityBase
from app.modules.module_2.implementations import (
    SoftwareVulnerability,
    ConfigurationVulnerability,
    WeakPasswordVulnerability,
    VulnerabilityServices,
)
from app.modules.module_2.repository import Repository


# Testlerde ortak alanları tekrar yazmamak için varsayılan değerleri döndürür
def common_fields(**overrides) -> dict:
    fields = {"vuln_id": "V-001", "asset_id": "srv-01", "title": "Test vulnerability", "severity_score": 5.0, "due_date": date.today() + timedelta(days=30)}
    fields.update(overrides)
    return fields


# Varsayılan değerlerle yazılım zafiyeti oluşturur
def make_software(**overrides) -> SoftwareVulnerability:
    return SoftwareVulnerability(**{"software_name": "Apache", "software_version": "2.4.29", **common_fields(**overrides)})


# Varsayılan değerlerle yapılandırma zafiyeti oluşturur
def make_configuration(**overrides) -> ConfigurationVulnerability:
    return ConfigurationVulnerability(**{"misconfiguration": "PermitRootLogin yes", **common_fields(**overrides)})


# Varsayılan değerlerle zayıf şifre zafiyeti oluşturur
def make_weak_password(**overrides) -> WeakPasswordVulnerability:
    return WeakPasswordVulnerability(**{"account_name": "user01", **common_fields(**overrides)})


# Zafiyet nesnelerinin oluşturulmasını ve sınıf yapısını test eder
class TestVulnerabilityCreation(unittest.TestCase):

    # Yazılım zafiyetinin tüm alanlarıyla doğru oluşturulduğunu kontrol eder
    def test_create_software_vulnerability(self):
        v = make_software()
        self.assertEqual(v.vuln_id, "V-001")
        self.assertEqual(v.asset_id, "srv-01")
        self.assertEqual(v.title, "Test vulnerability")
        self.assertEqual(v.severity_score, 5.0)
        self.assertEqual(v.software_name, "Apache")
        self.assertEqual(v.software_version, "2.4.29")


    # Yapılandırma zafiyetinin kendine özgü alanını kontrol eder
    def test_create_configuration_vulnerability(self):
        v = make_configuration()
        self.assertEqual(v.misconfiguration, "PermitRootLogin yes")
        self.assertIsInstance(v, VulnerabilityBase)


    # Zayıf şifre zafiyetinin kendine özgü alanını kontrol eder
    def test_create_weak_password_vulnerability(self):
        v = make_weak_password()
        self.assertEqual(v.account_name, "user01")
        self.assertIsInstance(v, VulnerabilityBase)


    # Alt sınıfların yalnızca isimli argümanla oluşturulabildiğini kontrol eder
    def test_subclass_requires_keyword_arguments(self):
        with self.assertRaises(TypeError):
            SoftwareVulnerability("Apache", "2.4", "V-001", "srv-01", "t", 5.0, "2026-12-31")


    # Soyut temel sınıfın doğrudan örneklenemediğini kontrol eder
    def test_base_class_cannot_be_instantiated(self):
        with self.assertRaises(TypeError):
            VulnerabilityBase("V-001", "srv-01", "t", 5.0, "2026-12-31")


    # __str__ metodunu yazmayan bir alt sınıfın oluşturulamadığını kontrol eder
    def test_subclass_without_str_cannot_be_created(self):
        # __str__ metodunu yazmayan eksik bir alt sınıfı temsil eder
        class IncompleteVulnerability(VulnerabilityBase):
            # Test için boş bir düzeltme önerisi döndürür
            def fix_advice(self) -> str:
                return ""

            # Test için sabit bir düzeltme süresi döndürür
            def default_fix_days(self) -> int:
                return 1

        with self.assertRaises(TypeError):
            IncompleteVulnerability("V-001", "srv-01", "t", 5.0, "2026-12-31")


# vuln_id ve asset_id kimlik alanlarını test eder
class TestIdFields(unittest.TestCase):

    # Kimlik alanlarındaki baş ve son boşlukların temizlendiğini kontrol eder
    def test_id_fields_are_stripped(self):
        v = make_software(vuln_id="  V-002 ", asset_id=" srv-02 ")
        self.assertEqual((v.vuln_id, v.asset_id), ("V-002", "srv-02"))


    # Boş veya yalnızca boşluk içeren kimlik alanlarının reddedildiğini kontrol eder
    def test_empty_id_fields_raise(self):
        for field in ("vuln_id", "asset_id"):
            for value in ("", "   "):
                with self.subTest(field=field, value=value):
                    with self.assertRaises(ValueError):
                        make_software(**{field: value})


    # Kimlik alanlarına metin dışı tür verilince TypeError fırlatıldığını kontrol eder
    def test_non_string_id_fields_raise(self):
        for field in ("vuln_id", "asset_id"):
            for value in (123, None):
                with self.subTest(field=field, value=value):
                    with self.assertRaises(TypeError):
                        make_software(**{field: value})


    # Kimlik alanlarının salt okunur olduğunu kontrol eder
    def test_id_fields_are_read_only(self):
        v = make_software()
        with self.assertRaises(AttributeError):
            v.vuln_id = "V-999"
        with self.assertRaises(AttributeError):
            v.asset_id = "srv-99"


    # Kimlik alanlarına atama denemesinden sonra değerlerin değişmediğini kontrol eder
    def test_id_fields_keep_value_after_failed_assignment(self):
        v = make_software()
        for field in ("vuln_id", "asset_id"):
            with self.subTest(field=field):
                with self.assertRaises(AttributeError):
                    setattr(v, field, "changed")
        self.assertEqual((v.vuln_id, v.asset_id), ("V-001", "srv-01"))


# title alanının doğrulanmasını ve güncellenmesini test eder
class TestTitle(unittest.TestCase):

    # Oluşturma sırasında başlıktaki baş ve son boşlukların temizlendiğini kontrol eder
    def test_title_is_stripped_on_creation(self):
        self.assertEqual(make_software(title="  Old Apache  ").title, "Old Apache")


    # Boş veya yalnızca boşluk içeren başlığın reddedildiğini kontrol eder
    def test_empty_title_raises(self):
        for value in ("", "   "):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    make_software(title=value)


    # Başlığın setter üzerinden güncellenebildiğini ve boşluklarının temizlendiğini kontrol eder
    def test_title_can_be_updated_and_is_stripped(self):
        v = make_software()
        v.title = "  Updated title  "
        self.assertEqual(v.title, "Updated title")


    # Başlığa metin dışı değer atanamadığını ve eski değerin korunduğunu kontrol eder
    def test_title_rejects_non_string(self):
        v = make_software()
        for value in (None, 42, ["title"]):
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    v.title = value
        self.assertEqual(v.title, "Test vulnerability")


# severity_score doğrulamasını ve puandan severity_level hesaplamasını test eder
class TestSeverityScore(unittest.TestCase):

    # Aralık dışındaki puanların ValueError ile reddedildiğini kontrol eder
    def test_out_of_range_scores_raise(self):
        for score in (-0.1, -5, 10.1, 11, 100):
            with self.subTest(score=score):
                with self.assertRaises(ValueError):
                    make_software(severity_score=score)


    # Sınır değerlerinin (0 ve 10) kabul edildiğini kontrol eder
    def test_boundary_scores_are_valid(self):
        self.assertEqual(make_software(severity_score=0).severity_score, 0.0)
        self.assertEqual(make_software(severity_score=10).severity_score, 10.0)


    # Sayı dışı puanların TypeError ile reddedildiğini kontrol eder
    def test_non_numeric_scores_raise(self):
        for score in ("5", None, [5]):
            with self.subTest(score=score):
                with self.assertRaises(TypeError):
                    make_software(severity_score=score)


    # Mantıksal değerlerin puan olarak kabul edilmediğini kontrol eder
    def test_bool_score_raises(self):
        with self.assertRaises(TypeError):
            make_software(severity_score=True)


    # Tam sayı puanın float olarak saklandığını kontrol eder
    def test_integer_score_is_stored_as_float(self):
        self.assertIsInstance(make_software(severity_score=7).severity_score, float)


    # Geçersiz puan atamasında eski puanın korunduğunu kontrol eder
    def test_failed_update_keeps_old_score(self):
        v = make_software(severity_score=5)
        with self.assertRaises(ValueError):
            v.severity_score = 15
        self.assertEqual(v.severity_score, 5.0)


    # Puan sınırlarının sınıf sabitlerinden geldiğini kontrol eder
    def test_score_limits_come_from_class_constants(self):
        self.assertEqual(VulnerabilityBase.MIN_SEVERITY_SCORE, 0.0)
        self.assertEqual(VulnerabilityBase.MAX_SEVERITY_SCORE, 10.0)
        make_software(severity_score=VulnerabilityBase.MAX_SEVERITY_SCORE)
        with self.assertRaises(ValueError):
            make_software(severity_score=VulnerabilityBase.MAX_SEVERITY_SCORE + 0.01)


    # Puanların doğru önem derecesine çevrildiğini kontrol eder
    def test_score_to_level_mapping(self):
        cases = [(0, "none"), (0.1, "low"), (3.9, "low"), (4.0, "medium"), (6.9, "medium"), (7.0, "high"), (8.9, "high"), (9.0, "critical"), (10, "critical")]
        for score, expected in cases:
            with self.subTest(score=score):
                self.assertEqual(VulnerabilityBase.severity_level_from_score(score), expected)


    # Puan değiştiğinde derecenin otomatik güncellendiğini kontrol eder
    def test_level_updates_with_score(self):
        v = make_software(severity_score=3)
        self.assertEqual(v.severity_level, "low")
        v.severity_score = 9.5
        self.assertEqual(v.severity_level, "critical")


    # Derecenin dışarıdan değiştirilemediğini kontrol eder
    def test_severity_level_is_read_only(self):
        with self.assertRaises(AttributeError):
            make_software().severity_level = "critical"


    # Hesaplanan her derecenin geçerli dereceler listesinde olduğunu kontrol eder
    def test_levels_are_consistent(self):
        valid = VulnerabilityBase.get_valid_severity_levels()
        for score in (0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10.0):
            with self.subTest(score=score):
                self.assertIn(VulnerabilityBase.severity_level_from_score(score), valid)


    # Geçerli önem derecelerinin düşükten yükseğe sıralı olduğunu kontrol eder
    def test_valid_severity_levels_are_ordered(self):
        self.assertEqual(VulnerabilityBase.get_valid_severity_levels(), ("none", "low", "medium", "high", "critical"))


# due_date alanının farklı girdi türleriyle davranışını test eder
class TestDueDate(unittest.TestCase):

    # YYYY-MM-DD biçimli metnin date nesnesine çevrildiğini kontrol eder
    def test_string_is_converted_to_date(self):
        v = make_software(due_date="2026-12-31")
        self.assertEqual(v.due_date, date(2026, 12, 31))
        self.assertIs(type(v.due_date), date)


    # date nesnesinin olduğu gibi saklandığını kontrol eder
    def test_date_object_is_accepted(self):
        self.assertEqual(make_software(due_date=date(2027, 1, 15)).due_date, date(2027, 1, 15))


    # datetime nesnesinin saat bilgisi atılarak date olarak saklandığını kontrol eder
    def test_datetime_is_converted_to_date(self):
        v = make_software(due_date=datetime(2026, 12, 31, 15, 30))
        self.assertEqual(v.due_date, date(2026, 12, 31))
        self.assertIs(type(v.due_date), date)


    # Yanlış biçimli veya var olmayan tarihlerin reddedildiğini kontrol eder
    def test_invalid_date_strings_raise(self):
        for value in ("31.12.2026", "2026-02-30", "tomorrow", ""):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    make_software(due_date=value)


    # Tarih dışı türlerin TypeError ile reddedildiğini kontrol eder
    def test_invalid_date_type_raises(self):
        for value in (20261231, None, ["2026-12-31"]):
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    make_software(due_date=value)


    # Son tarihin oluşturulduktan sonra date veya metin ile güncellenebildiğini kontrol eder
    def test_due_date_can_be_updated(self):
        v = make_software()
        v.due_date = date(2027, 3, 1)
        self.assertEqual(v.due_date, date(2027, 3, 1))
        v.due_date = "2027-04-15"
        self.assertEqual(v.due_date, date(2027, 4, 15))


    # Geçersiz son tarih atamasında eski tarihin korunduğunu kontrol eder
    def test_failed_due_date_update_keeps_old_value(self):
        v = make_software(due_date="2027-01-10")
        with self.assertRaises(ValueError):
            v.due_date = "10.01.2027"
        self.assertEqual(v.due_date, date(2027, 1, 10))


# status alanını ve durum geçiş kurallarını test eder
class TestStatus(unittest.TestCase):

    # Durum verilmezse zafiyetin açık durumda başladığını kontrol eder
    def test_default_status_is_open(self):
        self.assertEqual(make_software().status, "open")


    # Başlangıç durumunun dışarıdan verilebildiğini kontrol eder
    def test_initial_status_can_be_given(self):
        self.assertEqual(make_software(status="fixed").status, "fixed")


    # Geçersiz başlangıç durumunun reddedildiğini kontrol eder
    def test_invalid_initial_status_raises(self):
        with self.assertRaises(ValueError):
            make_software(status="closed")


    # Geçerli durumların listesini kontrol eder
    def test_valid_statuses(self):
        self.assertEqual(set(VulnerabilityBase.get_valid_statuses()), {"open", "in_fix", "fixed", "accepted"})


    # open -> in_fix -> fixed geçişlerinin başarılı olduğunu kontrol eder
    def test_full_fix_path(self):
        v = make_software()
        v.status = "in_fix"
        self.assertEqual(v.status, "in_fix")
        v.status = "fixed"
        self.assertEqual(v.status, "fixed")


    # Açık zafiyetin kabul edilebildiğini kontrol eder
    def test_open_to_accepted(self):
        v = make_software()
        v.status = "accepted"
        self.assertEqual(v.status, "accepted")


    # Giderilmiş zafiyetin yeniden açılabildiğini kontrol eder
    def test_fixed_can_be_reopened(self):
        v = make_software(status="fixed")
        v.status = "open"
        self.assertEqual(v.status, "open")


    # Kabul edilmiş zafiyetin yalnızca yeniden açılabildiğini kontrol eder
    def test_accepted_can_only_be_reopened(self):
        v = make_software(status="accepted")
        v.status = "open"
        self.assertEqual(v.status, "open")
        for target in ("in_fix", "fixed"):
            with self.subTest(target=target):
                with self.assertRaises(ValueError):
                    make_software(status="accepted").status = target


    # Açık zafiyetin doğrudan giderildi durumuna geçemediğini kontrol eder
    def test_open_cannot_jump_to_fixed(self):
        with self.assertRaises(ValueError):
            make_software().status = "fixed"


    # Geçersiz durum adının reddedildiğini kontrol eder
    def test_invalid_status_name_raises(self):
        with self.assertRaises(ValueError):
            make_software().status = "closed"


    # Metin dışı durum değerinin TypeError ile reddedildiğini kontrol eder
    def test_non_string_status_raises(self):
        with self.assertRaises(TypeError):
            make_software().status = 1


    # Başarısız geçişten sonra durumun değişmediğini kontrol eder
    def test_failed_transition_keeps_status(self):
        v = make_software()
        with self.assertRaises(ValueError):
            v.status = "fixed"
        self.assertEqual(v.status, "open")


    # can_transition_to metodunun geçiş tablosuna uygun sonuç verdiğini kontrol eder
    def test_can_transition_to(self):
        v = make_software()
        self.assertTrue(v.can_transition_to("in_fix"))
        self.assertTrue(v.can_transition_to("accepted"))
        self.assertFalse(v.can_transition_to("fixed"))


    # Her durumdan her duruma geçişin beklenen kurala uyduğunu kontrol eder
    def test_full_transition_table(self):
        allowed = {"open": {"in_fix", "accepted"}, "in_fix": {"open", "fixed"}, "fixed": {"open"}, "accepted": {"open"}}
        for current in allowed:
            for target in VulnerabilityBase.get_valid_statuses():
                with self.subTest(current=current, target=target):
                    v = make_software(status=current)
                    self.assertEqual(v.can_transition_to(target), target in allowed[current])


if __name__ == "__main__":
    unittest.main()
