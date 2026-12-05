import unittest
from datetime import date, datetime, timedelta

from app.modules.module_2.base import VulnerabilityBase
from app.modules.module_2.implementations import (
    SoftwareVulnerability,
    ConfigurationVulnerability,
    WeakPasswordVulnerability,
    VulnerabilityService,
)
from app.modules.module_2.repository import VulnerabilityRepository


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


# Demo'da her varlığı envanterde var sayan sahte varlık servisi
class FakeAssetService:
    # Her varlık kimliği için True döndürür
    def get_asset(self, asset_id: str) -> bool:
        return True


# Hiçbir varlığı envanterde bulamayan sahte varlık servisi
class EmptyAssetService:
    # Her varlık kimliği için None döndürür
    def get_asset(self, asset_id: str) -> None:
        return None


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


# Alt sınıflara özgü alanları (yazılım, hatalı ayar, hesap) test eder
class TestSubclassFields(unittest.TestCase):

    # Alt sınıfa özgü boş alanların reddedildiğini kontrol eder
    def test_empty_subclass_fields_raise(self):
        with self.assertRaises(ValueError):
            make_software(software_name=" ")
        with self.assertRaises(ValueError):
            make_configuration(misconfiguration="")
        with self.assertRaises(ValueError):
            make_weak_password(account_name="  ")


    # Alt sınıflara özgü kimlik bilgisi alanlarının salt okunur olduğunu kontrol eder
    def test_subclass_specific_fields_are_read_only(self):
        cases = [(make_software(), "software_name"), (make_configuration(), "misconfiguration"), (make_weak_password(), "account_name")]
        for v, field in cases:
            with self.subTest(field=field):
                old_value = getattr(v, field)
                with self.assertRaises(AttributeError):
                    setattr(v, field, "changed")
                self.assertEqual(getattr(v, field), old_value)


    # Yazılım sürümünün setter üzerinden güncellenebildiğini kontrol eder
    def test_software_version_can_be_updated(self):
        v = make_software()
        v.software_version = "2.4.58"
        self.assertEqual(v.software_version, "2.4.58")


    # Yazılım sürümüne boş değer atanamadığını kontrol eder
    def test_software_version_rejects_empty(self):
        v = make_software()
        with self.assertRaises(ValueError):
            v.software_version = "   "


    # Yazılım sürümüne metin dışı değer atanamadığını kontrol eder
    def test_software_version_rejects_non_string(self):
        v = make_software()
        for value in (2.4, None):
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    v.software_version = value
        self.assertEqual(v.software_version, "2.4.29")


# Alt sınıfların __str__, __repr__ ve soyut metotları kendine göre uyguladığını test eder
class TestPolymorphism(unittest.TestCase):

    # Metin gösteriminin ortak bilgileri ve alt sınıf bilgisini içerdiğini kontrol eder
    def test_str_contains_common_and_specific_info(self):
        cases = [(make_software(), "Apache"), (make_configuration(), "PermitRootLogin yes"), (make_weak_password(), "user01")]
        for v, specific in cases:
            with self.subTest(type=type(v).__name__):
                text = str(v)
                self.assertIn("V-001", text)
                self.assertIn("srv-01", text)
                self.assertIn(specific, text)


    # Geliştirici gösteriminin sınıf adını ve temel alanları içerdiğini kontrol eder
    def test_repr_shows_class_name_and_fields(self):
        for v in (make_software(), make_configuration(), make_weak_password()):
            with self.subTest(type=type(v).__name__):
                text = repr(v)
                self.assertTrue(text.startswith(type(v).__name__ + "("))
                self.assertIn("vuln_id='V-001'", text)
                self.assertIn("status='open'", text)


    # Her alt sınıfın düzeltme önerisinde kendi alanını kullandığını kontrol eder
    def test_fix_advice_uses_subclass_fields(self):
        self.assertIn("Apache 2.4.29", make_software().fix_advice())
        self.assertIn("PermitRootLogin yes", make_configuration().fix_advice())
        self.assertIn("user01", make_weak_password().fix_advice())


    # Her alt sınıfın farklı düzeltme önerisi döndürdüğünü kontrol eder
    def test_fix_advice_differs_by_type(self):
        advices = {v.fix_advice() for v in (make_software(), make_configuration(), make_weak_password())}
        self.assertEqual(len(advices), 3)


    # Türlere göre önerilen düzeltme sürelerini kontrol eder
    def test_default_fix_days_by_type(self):
        self.assertEqual(make_software().default_fix_days(), 30)
        self.assertEqual(make_configuration().default_fix_days(), 14)
        self.assertEqual(make_weak_password().default_fix_days(), 7)


    # Yetkili hesaplarda sürenin kısaldığını ve büyük harfin fark etmediğini kontrol eder
    def test_privileged_account_has_shorter_fix_days(self):
        for name in ("admin", "ROOT", "Administrator"):
            with self.subTest(name=name):
                v = make_weak_password(account_name=name)
                self.assertTrue(v.is_privileged())
                self.assertEqual(v.default_fix_days(), 1)


    # Aynı döngüde farklı türlerin kendi metotlarını çalıştırdığını kontrol eder
    def test_same_call_on_mixed_list(self):
        vulnerabilities = [make_software(), make_configuration(), make_weak_password(account_name="root")]
        self.assertEqual([v.default_fix_days() for v in vulnerabilities], [30, 14, 1])


# VulnerabilityRepository katmanının kayıt yönetimini ve sorgularını test eder
class TestRepository(unittest.TestCase):

    # Her testten önce depoyu boşaltır
    def setUp(self):
        VulnerabilityRepository.clear()


    # Eklenen kaydın ID ile bulunabildiğini kontrol eder
    def test_add_and_find(self):
        v = make_software()
        VulnerabilityRepository.add(v)
        self.assertIs(VulnerabilityRepository.find("V-001"), v)
        self.assertTrue(VulnerabilityRepository.is_exists("V-001"))


    # Aynı ID ile ikinci kayıt eklenemediğini kontrol eder
    def test_duplicate_id_raises(self):
        VulnerabilityRepository.add(make_software())
        with self.assertRaises(ValueError):
            VulnerabilityRepository.add(make_configuration())


    # Zafiyet olmayan nesnenin eklenemediğini kontrol eder
    def test_add_wrong_type_raises(self):
        for value in ("V-001", None, {"vuln_id": "V-001"}):
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    VulnerabilityRepository.add(value)


    # Silinen kaydın artık bulunamadığını kontrol eder
    def test_remove(self):
        VulnerabilityRepository.add(make_software())
        VulnerabilityRepository.remove("V-001")
        self.assertIsNone(VulnerabilityRepository.find("V-001"))
        self.assertFalse(VulnerabilityRepository.is_exists("V-001"))


    # Olmayan kaydın silinmeye çalışılınca hata verdiğini kontrol eder
    def test_remove_missing_raises(self):
        with self.assertRaises(ValueError):
            VulnerabilityRepository.remove("V-404")


    # Silinen ID ile yeniden kayıt eklenebildiğini kontrol eder
    def test_id_can_be_reused_after_remove(self):
        VulnerabilityRepository.add(make_software())
        VulnerabilityRepository.remove("V-001")
        VulnerabilityRepository.add(make_configuration())
        self.assertIsInstance(VulnerabilityRepository.find("V-001"), ConfigurationVulnerability)


    # clear metodunun tüm kayıtları ve varlık indeksini temizlediğini kontrol eder
    def test_clear(self):
        VulnerabilityRepository.add(make_software())
        VulnerabilityRepository.clear()
        self.assertEqual(VulnerabilityRepository.get_all(), [])
        self.assertEqual(VulnerabilityRepository.get_all_asset_ids(), [])


    # Olmayan ID arandığında None döndüğünü kontrol eder
    def test_find_missing_returns_none(self):
        self.assertIsNone(VulnerabilityRepository.find("V-404"))


    # Bir varlığın tüm zafiyetlerinin listelendiğini kontrol eder
    def test_filter_by_asset_returns_all_matches(self):
        VulnerabilityRepository.add(make_software(vuln_id="V-1", asset_id="srv-01"))
        VulnerabilityRepository.add(make_configuration(vuln_id="V-2", asset_id="srv-01"))
        VulnerabilityRepository.add(make_weak_password(vuln_id="V-3", asset_id="ws-02"))
        self.assertEqual({v.vuln_id for v in VulnerabilityRepository.filter_by_asset("srv-01")}, {"V-1", "V-2"})
        self.assertEqual(VulnerabilityRepository.filter_by_asset("unknown"), [])


    # Silme işleminden sonra varlık filtresinin güncel kaldığını kontrol eder
    def test_filter_by_asset_after_remove(self):
        VulnerabilityRepository.add(make_software(vuln_id="V-1"))
        VulnerabilityRepository.add(make_software(vuln_id="V-2"))
        VulnerabilityRepository.remove("V-1")
        self.assertEqual([v.vuln_id for v in VulnerabilityRepository.filter_by_asset("srv-01")], ["V-2"])


    # Duruma göre filtrelemenin doğru kayıtları döndürdüğünü kontrol eder
    def test_filter_by_status(self):
        VulnerabilityRepository.add(make_software(vuln_id="V-1"))
        VulnerabilityRepository.add(make_software(vuln_id="V-2", status="fixed"))
        self.assertEqual([v.vuln_id for v in VulnerabilityRepository.filter_by_status("fixed")], ["V-2"])
        self.assertEqual(VulnerabilityRepository.filter_by_status("accepted"), [])


    # Önem derecesine göre filtrelemenin doğru kayıtları döndürdüğünü kontrol eder
    def test_filter_by_severity_level(self):
        VulnerabilityRepository.add(make_software(vuln_id="V-1", severity_score=9.5))
        VulnerabilityRepository.add(make_software(vuln_id="V-2", severity_score=2))
        VulnerabilityRepository.add(make_software(vuln_id="V-3", severity_score=9.0))
        self.assertEqual({v.vuln_id for v in VulnerabilityRepository.filter_by_severity_level("critical")}, {"V-1", "V-3"})
        self.assertEqual([v.vuln_id for v in VulnerabilityRepository.filter_by_severity_level("low")], ["V-2"])


    # Türe göre sayımın alt türleri doğru saydığını kontrol eder
    def test_count_by_type(self):
        VulnerabilityRepository.add(make_software(vuln_id="V-1"))
        VulnerabilityRepository.add(make_software(vuln_id="V-2"))
        VulnerabilityRepository.add(make_weak_password(vuln_id="V-3"))
        self.assertEqual(VulnerabilityRepository.count_by_type(SoftwareVulnerability), 2)
        self.assertEqual(VulnerabilityRepository.count_by_type(ConfigurationVulnerability), 0)
        self.assertEqual(VulnerabilityRepository.count_by_type(VulnerabilityBase), 3)


    # Kayıtlı ID ve varlık listelerinin güncel kaldığını kontrol eder
    def test_get_ids_and_asset_ids(self):
        VulnerabilityRepository.add(make_software(vuln_id="V-1", asset_id="srv-01"))
        VulnerabilityRepository.add(make_software(vuln_id="V-2", asset_id="ws-02"))
        self.assertEqual(set(VulnerabilityRepository.get_ids()), {"V-1", "V-2"})
        self.assertEqual(set(VulnerabilityRepository.get_all_asset_ids()), {"srv-01", "ws-02"})
        VulnerabilityRepository.remove("V-2")
        self.assertEqual(VulnerabilityRepository.get_all_asset_ids(), ["srv-01"])


    # get_all ile alınan listenin depoyu değiştirmediğini kontrol eder
    def test_get_all_returns_copy(self):
        VulnerabilityRepository.add(make_software())
        VulnerabilityRepository.get_all().clear()
        self.assertEqual(len(VulnerabilityRepository.get_all()), 1)


# Servis katmanındaki iş kurallarını test eder
class TestVulnerabilityService(unittest.TestCase):

    # Her testten önce depoyu boşaltır ve sahte varlık servisini ayarlar
    def setUp(self):
        VulnerabilityRepository.clear()
        VulnerabilityService.set_asset_service(FakeAssetService())


    # Her testten sonra varlık servisini sıfırlar
    def tearDown(self):
        VulnerabilityService.set_asset_service(None)


    # Envanterde olmayan varlığa zafiyet kaydı açılamadığını kontrol eder
    def test_register_rejects_unknown_asset(self):
        VulnerabilityService.set_asset_service(EmptyAssetService())
        with self.assertRaises(ValueError):
            VulnerabilityService.register_vulnerability(make_software())
        self.assertFalse(VulnerabilityRepository.is_exists("V-001"))


    # Varlık servisi ayarlanmadan kayıt yapılamadığını kontrol eder
    def test_register_without_asset_service_raises(self):
        VulnerabilityService.set_asset_service(None)
        with self.assertRaises(ValueError):
            VulnerabilityService.register_vulnerability(make_software())


    # Servis üzerinden kaydedilen zafiyetin depoya eklendiğini kontrol eder
    def test_register_vulnerability(self):
        VulnerabilityService.register_vulnerability(make_software())
        self.assertTrue(VulnerabilityRepository.is_exists("V-001"))


    # Servis üzerinden zafiyet bulma ve silme işlemlerini kontrol eder
    def test_find_and_remove_vulnerability(self):
        v = make_software()
        VulnerabilityRepository.add(v)
        self.assertIs(VulnerabilityService.find_vulnerability("V-001"), v)
        VulnerabilityService.remove_vulnerability("V-001")
        self.assertIsNone(VulnerabilityService.find_vulnerability("V-001"))
        with self.assertRaises(ValueError):
            VulnerabilityService.remove_vulnerability("V-001")


    # Servis üzerinden başlık ve puan değişikliğini kontrol eder
    def test_change_title_and_score(self):
        VulnerabilityRepository.add(make_software(severity_score=3))
        VulnerabilityService.change_title("V-001", "New title")
        VulnerabilityService.change_severity_score("V-001", 9.5)
        self.assertEqual(VulnerabilityService.find_vulnerability("V-001").title, "New title")
        self.assertEqual(VulnerabilityService.find_vulnerability("V-001").severity_level, "critical")


    # Geçersiz başlık ve puan değişikliklerinin reddedildiğini kontrol eder
    def test_invalid_title_and_score_changes_raise(self):
        VulnerabilityRepository.add(make_software())
        with self.assertRaises(ValueError):
            VulnerabilityService.change_title("V-001", "  ")
        with self.assertRaises(ValueError):
            VulnerabilityService.change_severity_score("V-001", 11)
        self.assertEqual(VulnerabilityService.find_vulnerability("V-001").severity_score, 5.0)


    # Servis üzerinden geçerli durum değişikliğini kontrol eder
    def test_change_status(self):
        VulnerabilityRepository.add(make_software())
        VulnerabilityService.change_status("V-001", "in_fix")
        self.assertEqual(VulnerabilityRepository.find("V-001").status, "in_fix")


    # Olmayan kaydın durumunun değiştirilemediğini kontrol eder
    def test_change_status_missing_id_raises(self):
        with self.assertRaises(ValueError):
            VulnerabilityService.change_status("V-404", "in_fix")


    # Servisin geçersiz geçişi reddettiğini kontrol eder
    def test_change_status_invalid_transition_raises(self):
        VulnerabilityRepository.add(make_software())
        with self.assertRaises(ValueError):
            VulnerabilityService.change_status("V-001", "fixed")


    # Olmayan ID ile çağrılan servis metotlarının hata verdiğini kontrol eder
    def test_methods_with_missing_id_raise(self):
        calls = [
            lambda: VulnerabilityService.change_title("V-404", "t"),
            lambda: VulnerabilityService.change_severity_score("V-404", 5),
            lambda: VulnerabilityService.change_status("V-404", "in_fix"),
            lambda: VulnerabilityService.remove_vulnerability("V-404"),
        ]
        for i, call in enumerate(calls):
            with self.subTest(call=i):
                with self.assertRaises(ValueError):
                    call()


    # Servisin puandan derece belirlediğini ve geçersiz puanı reddettiğini kontrol eder
    def test_determine_severity_level(self):
        self.assertEqual(VulnerabilityService.determine_severity_level(8.5), "high")
        with self.assertRaises(ValueError):
            VulnerabilityService.determine_severity_level(15)


    # Servisin sayı olmayan puanı TypeError ile reddettiğini kontrol eder
    def test_determine_severity_level_rejects_non_numeric(self):
        for value in ("8.5", None, True):
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    VulnerabilityService.determine_severity_level(value)


    # Varlığa göre listelemenin puana göre azalan sırada olduğunu kontrol eder
    def test_list_by_asset_sorted_descending(self):
        for i, score in enumerate((5, 9.1, 7.5)):
            VulnerabilityRepository.add(make_software(vuln_id=f"V-{i}", severity_score=score))
        scores = [v.severity_score for v in VulnerabilityService.list_by_asset("srv-01")]
        self.assertEqual(scores, [9.1, 7.5, 5.0])


    # Artan sıralama seçeneğini kontrol eder
    def test_list_by_asset_ascending(self):
        for i, score in enumerate((5, 9.1, 7.5)):
            VulnerabilityRepository.add(make_software(vuln_id=f"V-{i}", severity_score=score))
        scores = [v.severity_score for v in VulnerabilityService.list_by_asset("srv-01", descending=False)]
        self.assertEqual(scores, [5.0, 7.5, 9.1])


    # Yalnızca açık zafiyetleri listeleme seçeneğini kontrol eder
    def test_list_by_asset_only_open(self):
        VulnerabilityRepository.add(make_software(vuln_id="V-1"))
        VulnerabilityRepository.add(make_software(vuln_id="V-2", status="in_fix"))
        VulnerabilityRepository.add(make_software(vuln_id="V-3", status="fixed"))
        VulnerabilityRepository.add(make_software(vuln_id="V-4", status="accepted"))
        result = VulnerabilityService.list_by_asset("srv-01", only_open=True)
        self.assertEqual({v.vuln_id for v in result}, {"V-1", "V-2"})


    # Zafiyeti olmayan varlık için boş liste döndüğünü kontrol eder
    def test_list_by_asset_unknown_asset(self):
        self.assertEqual(VulnerabilityService.list_by_asset("unknown"), [])


    # Süresi geçmiş ve kapanmamış zafiyetlerin listelendiğini kontrol eder
    def test_list_expired_vulnerabilities(self):
        today = date.today()
        VulnerabilityRepository.add(make_software(vuln_id="V-past", due_date=today - timedelta(days=5)))
        VulnerabilityRepository.add(make_software(vuln_id="V-future", due_date=today + timedelta(days=5)))
        VulnerabilityRepository.add(make_software(vuln_id="V-today", due_date=today))
        VulnerabilityRepository.add(make_software(vuln_id="V-fixed", due_date=today - timedelta(days=5), status="fixed"))
        VulnerabilityRepository.add(make_software(vuln_id="V-accepted", due_date=today - timedelta(days=5), status="accepted"))
        expired = VulnerabilityService.list_expired_vulnerabilities()
        self.assertEqual([v.vuln_id for v in expired], ["V-past"])


    # Süresi geçmiş listesinin en eski tarihten başladığını kontrol eder
    def test_list_expired_sorted_oldest_first(self):
        today = date.today()
        VulnerabilityRepository.add(make_software(vuln_id="V-recent", due_date=today - timedelta(days=1)))
        VulnerabilityRepository.add(make_software(vuln_id="V-old", due_date=today - timedelta(days=30)))
        self.assertEqual([v.vuln_id for v in VulnerabilityService.list_expired_vulnerabilities()], ["V-old", "V-recent"])


    # Ortalama puanın yalnızca açık zafiyetlerden hesaplandığını kontrol eder
    def test_average_severity_score_uses_open_only(self):
        VulnerabilityRepository.add(make_software(vuln_id="V-1", severity_score=8))
        VulnerabilityRepository.add(make_software(vuln_id="V-2", severity_score=6, status="in_fix"))
        VulnerabilityRepository.add(make_software(vuln_id="V-3", severity_score=1, status="fixed"))
        self.assertEqual(VulnerabilityService.calculate_average_severity_score_of("srv-01"), 7.0)
        self.assertEqual(VulnerabilityService.calculate_average_severity_score_of("unknown"), 0.0)


    # Varlıkların ortalama puana göre büyükten küçüğe sıralandığını kontrol eder
    def test_prioritize_orders_assets_by_average(self):
        VulnerabilityRepository.add(make_software(vuln_id="V-1", asset_id="srv-01", severity_score=4))
        VulnerabilityRepository.add(make_software(vuln_id="V-2", asset_id="fw-01", severity_score=9))
        VulnerabilityRepository.add(make_software(vuln_id="V-3", asset_id="ws-02", severity_score=6))
        self.assertEqual(VulnerabilityService.prioritize(), [("fw-01", 9.0), ("ws-02", 6.0), ("srv-01", 4.0)])


    # Özet raporun durum, derece ve gecikme sayılarını doğru hesapladığını kontrol eder
    def test_summary_report_counts(self):
        today = date.today()
        VulnerabilityRepository.add(make_software(vuln_id="V-1", severity_score=9.5, due_date=today - timedelta(days=1)))
        VulnerabilityRepository.add(make_configuration(vuln_id="V-2", severity_score=5))
        VulnerabilityRepository.add(make_weak_password(vuln_id="V-3", severity_score=2, status="fixed"))
        report = VulnerabilityService.summary_report()
        self.assertEqual(report["total"], 3)
        self.assertEqual(report["by_status"]["open"], 2)
        self.assertEqual(report["by_status"]["fixed"], 1)
        self.assertEqual(report["by_level"]["critical"], 1)
        self.assertEqual(report["by_level"]["medium"], 1)
        self.assertEqual(report["by_level"]["low"], 1)
        self.assertEqual(report["expired"], 1)
        self.assertEqual(len(report["items"]), 3)


    # Boş depoda özet raporun sıfırlarla döndüğünü kontrol eder
    def test_summary_report_empty(self):
        report = VulnerabilityService.summary_report()
        self.assertEqual(report["total"], 0)
        self.assertEqual(sum(report["by_status"].values()), 0)
        self.assertEqual(report["items"], [])


if __name__ == "__main__":
    unittest.main()
