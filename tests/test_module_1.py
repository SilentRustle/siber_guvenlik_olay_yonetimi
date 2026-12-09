import unittest

from app.modules.module_1.base import AssetBase
from app.modules.module_1.implementations import (
    ServerAsset, WorkstationAsset, NetworkDeviceAsset, AssetService,
)
from app.modules.module_1.repository import AssetRepository


# Her test için bağımsız örnek varlıklar oluşturur.
class AssetFixture(unittest.TestCase):
    # Her test öncesinde bağımsız varlıkları, repository ve servisi oluşturur.
    def setUp(self):
        self.server = ServerAsset('SRV-001', 'Web Sunucusu', '192.168.1.10',
                                  'Bilgi İşlem', 'high', 'Linux', False, False, True)
        self.workstation = WorkstationAsset('WKS-001', 'Ofis PC', '192.168.1.11',
                                            'Muhasebe', 'medium', 'user', True, False, False)
        self.network = NetworkDeviceAsset('NET-001', 'Ana Switch', '192.168.1.12',
                                          'Bilgi İşlem', 'high', 'switch', 24, 12, False)
        self.repository = AssetRepository()
        self.service = AssetService(self.repository)


# Ortak varlık özelliklerini ve doğrulama kurallarını test eder.
class TestAssetBase(AssetFixture):
    # Soyut ana sınıftan doğrudan nesne oluşturulamadığını test eder.
    def test_abstract_class(self):
        with self.assertRaises(TypeError):
            AssetBase('A', 'Name', '1.2.3.4', 'IT', 'low')

    # Varlığın ortak özelliklerinin doğru döndürüldüğünü test eder.
    def test_common_details(self):
        self.assertEqual(self.server.get_common_details(), {
            'asset_id': 'SRV-001', 'name': 'Web Sunucusu', 'ip_address': '192.168.1.10',
            'owner_unit': 'Bilgi İşlem', 'criticality': 'high', 'status': 'active',
        })

    # Geçerli IPv4 sınır değerlerinin kabul edildiğini test eder.
    def test_valid_ip_boundaries(self):
        for address in ('0.0.0.0', '255.255.255.255', ' 1.2.3.4 '):
            with self.subTest(address=address):
                self.assertEqual(AssetBase.validate_ip_address(address), address.strip())

    # Geçersiz IPv4 adreslerinin reddedildiğini test eder.
    def test_invalid_ip_formats(self):
        for address in ('1.2.3', '1.2.3.4.5', '256.1.1.1', '01.2.3.4',
                        '1..2.3', '-1.2.3.4', 'a.2.3.4', '١.2.3.4', '1.2.3.0000'):
            with self.subTest(address=address):
                with self.assertRaises(ValueError):
                    self.server.ip_address = address
                self.assertEqual(self.server.ip_address, '192.168.1.10')

    # Metin türünde olmayan IP adresinin reddedildiğini test eder.
    def test_ip_wrong_type(self):
        with self.assertRaises(TypeError):
            self.server.ip_address = 1234

    # Varlık kimliğinin sonradan değiştirilemediğini test eder.
    def test_read_only_id(self):
        with self.assertRaises(AttributeError):
            self.server.asset_id = 'NEW'
        self.assertEqual(self.server.asset_id, 'SRV-001')

    # Zorunlu metinsel alanların boş bırakılamadığını test eder.
    def test_blank_fields(self):
        for field in ('name', 'owner_unit', 'criticality', 'status'):
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    setattr(self.server, field, '   ')

    # Metinsel değerlerin temizlenmesini ve standartlaştırılmasını test eder.
    def test_normalized_fields(self):
        self.server.name = '  New name  '
        self.server.criticality = ' LOW '
        self.server.status = ' ISOLATED '
        self.assertEqual(self.server.name, 'New name')
        self.assertEqual(self.server.criticality, 'low')
        self.assertTrue(self.server.is_isolated())
        self.assertFalse(self.server.is_active())
        self.assertFalse(self.server.is_critical())

    # Geçersiz kritiklik ve durum değerlerinin reddedildiğini test eder.
    def test_invalid_choices(self):
        with self.assertRaises(ValueError):
            self.server.criticality = 'urgent'
        with self.assertRaises(ValueError):
            self.server.status = 'unknown'
        self.assertTrue(self.server.is_critical())
        self.assertTrue(self.server.is_active())

    # Kullanım dışı varlığın yeniden aktif veya izole edilemediğini test eder.
    def test_retired_terminal(self):
        self.server.status = 'retired'
        for status in ('active', 'isolated'):
            with self.subTest(status=status):
                with self.assertRaises(ValueError):
                    self.server.status = status
        self.assertEqual(self.server.status, 'retired')

    # Sınıf metotlarının geçerli kritiklik ve durum değerlerini döndürdüğünü test eder.
    def test_class_methods(self):
        self.assertEqual(ServerAsset.get_valid_criticalities(), ('low', 'medium', 'high'))
        self.assertEqual(AssetBase.get_valid_statuses(), ('active', 'isolated', 'retired'))


# Sunucuya özgü özellikleri ve risk formülünü test eder.
class TestServerAsset(AssetFixture):
    # Sunucu nesnesinin doğru başlangıç özellikleriyle oluşturulmasını test eder.
    def test_server_creation(self):
        server = ServerAsset(
            'SRV-003', 'Test Sunucusu', '192.168.1.50',
            'Bilgi İşlem', 'high', 'Linux', True, True, False
        )
        self.assertIsInstance(server, AssetBase)
        self.assertEqual(server.asset_id, 'SRV-003')
        self.assertEqual(server.name, 'Test Sunucusu')
        self.assertEqual(server.ip_address, '192.168.1.50')
        self.assertEqual(server.owner_unit, 'Bilgi İşlem')
        self.assertEqual(server.criticality, 'high')
        self.assertEqual(server.status, 'active')
        self.assertEqual(server.operating_system, 'Linux')
        self.assertTrue(server.backup_enabled)
        self.assertTrue(server.is_updated)
        self.assertFalse(server.internet_exposed)

    # Sunucunun risk bileşenlerini ve toplam risk puanını test eder.
    def test_risk_factors(self):
        self.assertEqual(self.server.get_risk_factors(), {
            'criticality': 40, 'missing_updates': 25,
            'internet_exposure': 20, 'missing_backup': 15,
        })
        self.assertEqual(self.server.calculate_risk_score(), 100)

    # Güvenlik iyileştirmelerinin risk puanını azalttığını test eder.
    def test_security_improvements(self):
        self.server.is_updated = True
        self.assertEqual(self.server.calculate_risk_score(), 75)
        self.server.internet_exposed = False
        self.assertEqual(self.server.calculate_risk_score(), 55)
        self.server.backup_enabled = True
        self.assertEqual(self.server.calculate_risk_score(), 40)

    # Sunucunun güvenlik alanlarında boolean dışındaki değerlerin reddedildiğini test eder.
    def test_boolean_validation(self):
        for field in ('backup_enabled', 'is_updated', 'internet_exposed'):
            with self.subTest(field=field):
                with self.assertRaises(TypeError):
                    setattr(self.server, field, 1)

    # İşletim sistemi bilgisinin temizlenmesini ve doğrulanmasını test eder.
    def test_operating_system(self):
        self.server.operating_system = ' Windows '
        self.assertEqual(self.server.operating_system, 'Windows')
        with self.assertRaises(ValueError):
            self.server.operating_system = ''

    # Sunucunun sözlükten aynı özelliklerle bağımsız bir nesne olarak oluşturulmasını test eder.
    def test_dictionary_roundtrip(self):
        data = self.server.get_details()
        copy = ServerAsset.from_dict(data)
        self.assertIsNot(copy, self.server)
        self.assertEqual(copy.get_details(), data)
        self.assertEqual(copy.calculate_risk_score(), 100)

    # Eksik zorunlu alan içeren sunucu verisinin reddedildiğini test eder.
    def test_dictionary_missing_field(self):
        data = self.server.get_details()
        del data['operating_system']
        with self.assertRaises(ValueError):
            ServerAsset.from_dict(data)

    # Bilinmeyen alan içeren sunucu verisinin reddedildiğini test eder.
    def test_dictionary_unknown_field(self):
        data = self.server.get_details()
        data['unknown'] = True
        with self.assertRaises(ValueError):
            ServerAsset.from_dict(data)


# İş istasyonunun güvenlik kontrollerini test eder.
class TestWorkstationAsset(AssetFixture):
    # İş istasyonunun doğru başlangıç özellikleriyle oluşturulmasını test eder.
    def test_workstation_creation(self):
        workstation = WorkstationAsset(
            'WKS-003', 'Test Bilgisayarı', '192.168.1.51',
            'Muhasebe', 'medium', 'test_user', True, True, False
        )
        self.assertIsInstance(workstation, AssetBase)
        self.assertEqual(workstation.asset_id, 'WKS-003')
        self.assertEqual(workstation.name, 'Test Bilgisayarı')
        self.assertEqual(workstation.ip_address, '192.168.1.51')
        self.assertEqual(workstation.owner_unit, 'Muhasebe')
        self.assertEqual(workstation.criticality, 'medium')
        self.assertEqual(workstation.status, 'active')
        self.assertEqual(workstation.username, 'test_user')
        self.assertTrue(workstation.antivirus_enabled)
        self.assertTrue(workstation.disk_encrypted)
        self.assertFalse(workstation.has_admin_privileges)

    # İş istasyonunun başlangıç risk puanını ve disk şifreleme riskini test eder.
    def test_initial_risk(self):
        self.assertEqual(self.workstation.calculate_risk_score(), 40)
        self.assertEqual(self.workstation.get_risk_factors()['missing_disk_encryption'], 15)

    # Yönetici yetkisi, antivirüs ve disk şifrelemesinin riske etkisini test eder.
    def test_admin_and_antivirus_risk(self):
        self.workstation.has_admin_privileges = True
        self.assertEqual(self.workstation.calculate_risk_score(), 60)
        self.workstation.antivirus_enabled = False
        self.assertEqual(self.workstation.calculate_risk_score(), 85)
        self.workstation.disk_encrypted = True
        self.assertEqual(self.workstation.calculate_risk_score(), 70)

    # Boş kullanıcı adının reddedildiğini ve mevcut adın korunduğunu test eder.
    def test_username_validation(self):
        with self.assertRaises(ValueError):
            self.workstation.username = ' '
        self.assertEqual(self.workstation.username, 'user')

    # İş istasyonunun güvenlik alanlarında boolean dışındaki değerlerin reddedildiğini test eder.
    def test_boolean_validation(self):
        for field in ('antivirus_enabled', 'disk_encrypted', 'has_admin_privileges'):
            with self.subTest(field=field):
                with self.assertRaises(TypeError):
                    setattr(self.workstation, field, 'True')

    # İş istasyonunun sözlükten aynı özellikler ve risk puanıyla oluşturulmasını test eder.
    def test_dictionary_roundtrip(self):
        data = self.workstation.get_details()
        copy = WorkstationAsset.from_dict(data)
        self.assertEqual(copy.get_details(), data)
        self.assertEqual(copy.calculate_risk_score(), 40)

    # Yanlış varlık türü içeren sözlüğün reddedildiğini test eder.
    def test_wrong_dictionary_type(self):
        data = self.workstation.get_details()
        data['asset_type'] = 'server'
        with self.assertRaises(ValueError):
            WorkstationAsset.from_dict(data)


# Ağ cihazının port ilişkisini ve risk hesaplamasını test eder.
class TestNetworkDeviceAsset(AssetFixture):
    # Ağ cihazının doğru başlangıç özellikleriyle oluşturulmasını test eder.
    def test_network_device_creation(self):
        network = NetworkDeviceAsset(
            'NET-003', 'Test Switch', '192.168.1.52',
            'Bilgi İşlem', 'low', 'switch', 24, 6, True
        )
        self.assertIsInstance(network, AssetBase)
        self.assertEqual(network.asset_id, 'NET-003')
        self.assertEqual(network.name, 'Test Switch')
        self.assertEqual(network.ip_address, '192.168.1.52')
        self.assertEqual(network.owner_unit, 'Bilgi İşlem')
        self.assertEqual(network.criticality, 'low')
        self.assertEqual(network.status, 'active')
        self.assertEqual(network.device_type, 'switch')
        self.assertEqual(network.port_count, 24)
        self.assertEqual(network.unused_enabled_ports, 6)
        self.assertTrue(network.firmware_updated)

    # Kullanılmayan etkin port oranını ve risk puanını test eder.
    def test_port_ratio_and_risk(self):
        self.assertEqual(self.network.get_unused_port_ratio(), 0.5)
        self.assertEqual(self.network.calculate_risk_score(), 88)

    # Firmware güncellemesinin ve port iyileştirmesinin riske etkisini test eder.
    def test_firmware_improvement(self):
        self.network.firmware_updated = True
        self.assertEqual(self.network.calculate_risk_score(), 52)
        self.network.unused_enabled_ports = 0
        self.assertEqual(self.network.calculate_risk_score(), 40)

    # Kullanılmayan etkin portların sınır değerlerini ve risk puanlarını test eder.
    def test_port_boundaries(self):
        self.network.unused_enabled_ports = 24
        self.assertEqual(self.network.calculate_risk_score(), 100)
        self.network.unused_enabled_ports = 0
        self.assertEqual(self.network.calculate_risk_score(), 75)

    # Geçersiz toplam port sayılarının reddedildiğini ve mevcut sayının korunduğunu test eder.
    def test_invalid_total_ports(self):
        for value in (0, -1, 11):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    self.network.port_count = value
        self.assertEqual(self.network.port_count, 24)

    # Geçersiz kullanılmayan etkin port sayılarının reddedildiğini test eder.
    def test_invalid_unused_ports(self):
        for value in (-1, 25):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    self.network.unused_enabled_ports = value
        self.assertEqual(self.network.unused_enabled_ports, 12)

    # Port sayılarında tam sayı dışındaki değerlerin ve boolean değerlerin reddedildiğini test eder.
    def test_port_types(self):
        for field in ('port_count', 'unused_enabled_ports'):
            for value in (True, 2.5, '24'):
                with self.subTest(field=field, value=value):
                    with self.assertRaises(TypeError):
                        setattr(self.network, field, value)

    # Firmware durumunda boolean dışındaki değerin reddedildiğini test eder.
    def test_firmware_type(self):
        with self.assertRaises(TypeError):
            self.network.firmware_updated = 0

    # Ağ cihazının sözlükten aynı özellikler ve risk puanıyla oluşturulmasını test eder.
    def test_dictionary_roundtrip(self):
        data = self.network.get_details()
        copy = NetworkDeviceAsset.from_dict(data)
        self.assertEqual(copy.get_details(), data)
        self.assertEqual(copy.calculate_risk_score(), 88)


# Sözlük tabanlı envanter işlemlerini test eder.
class TestAssetRepository(AssetFixture):
    # Boş envanterdeki sorgulama sonuçlarını test eder.
    def test_empty_repository(self):
        self.assertEqual(self.repository.count(), 0)
        self.assertEqual(self.repository.get_all(), [])
        self.assertIsNone(self.repository.find_by_id('missing'))
        self.assertFalse(self.repository.exists('missing'))

    # Varlık ekleme ve kimliğe göre bulma işlemlerini test eder.
    def test_add_and_find(self):
        self.repository.add(self.server)
        self.assertIs(self.repository.find_by_id(' SRV-001 '), self.server)
        self.assertTrue(self.repository.exists('SRV-001'))
        self.assertEqual(self.repository.count(), 1)

    # Aynı kimliğe sahip ikinci varlığın eklenemediğini test eder.
    def test_duplicate_id(self):
        self.repository.add(self.server)
        with self.assertRaises(ValueError):
            self.repository.add(ServerAsset.from_dict(self.server.get_details()))
        self.assertIs(self.repository.find_by_id('SRV-001'), self.server)

    # Geçersiz nesne türünün envantere eklenemediğini test eder.
    def test_wrong_asset_type(self):
        with self.assertRaises(TypeError):
            self.repository.add({'asset_id': 'A'})
        self.assertEqual(self.repository.count(), 0)

    # Aynı IP adresine sahip farklı varlıkların eklenebildiğini test eder.
    def test_duplicate_ip_allowed(self):
        self.workstation.ip_address = self.server.ip_address
        self.repository.add_many([self.server, self.workstation])
        self.assertEqual(self.repository.find_by_ip(self.server.ip_address), [self.server, self.workstation])

    # Kayıtlı varlığın envanterden silinmesini test eder.
    def test_delete(self):
        self.repository.add(self.server)
        self.assertIs(self.repository.delete('SRV-001'), self.server)
        self.assertFalse(self.repository.exists('SRV-001'))

    # Bulunmayan varlığı silme girişiminin hata oluşturduğunu test eder.
    def test_delete_missing(self):
        with self.assertRaises(KeyError):
            self.repository.delete('missing')

    # Birden fazla geçerli varlığın topluca eklenmesini test eder.
    def test_bulk_add_success(self):
        self.repository.add_many((self.server, self.workstation, self.network))
        self.assertEqual(self.repository.get_all(), [self.server, self.workstation, self.network])

    # Mevcut kimlik nedeniyle başarısız olan toplu eklemede envanterin korunduğunu test eder.
    def test_bulk_existing_id_atomic(self):
        self.repository.add(self.server)
        with self.assertRaises(ValueError):
            self.repository.add_many([self.workstation, self.server])
        self.assertEqual(self.repository.get_all(), [self.server])

    # Tekrarlanan kimlik içeren toplu eklemenin tamamen reddedildiğini test eder.
    def test_bulk_repeated_id_atomic(self):
        with self.assertRaises(ValueError):
            self.repository.add_many([self.server, self.workstation, self.server])
        self.assertEqual(self.repository.count(), 0)

    # Geçersiz nesne içeren toplu eklemede mevcut kayıtların korunduğunu test eder.
    def test_bulk_invalid_object_atomic(self):
        self.repository.add(self.server)
        with self.assertRaises(TypeError):
            self.repository.add_many([self.workstation, None])
        self.assertEqual(self.repository.get_all(), [self.server])

    # Durum ve kritiklik düzeyine göre filtrelemeyi test eder.
    def test_filter_status_and_criticality(self):
        self.network.status = 'isolated'
        self.repository.add_many([self.server, self.workstation, self.network])
        self.assertEqual(self.repository.filter_by_status('ISOLATED'), [self.network])
        self.assertEqual(self.repository.filter_by_criticality('high'), [self.server, self.network])

    # Birim, varlık adı ve türüne göre filtrelemeyi test eder.
    def test_filter_unit_name_and_type(self):
        self.repository.add_many([self.server, self.workstation, self.network])
        self.assertEqual(self.repository.filter_by_unit('BİLGİ İŞLEM'), [self.server, self.network])
        self.assertEqual(self.repository.search_by_name('SUNUCU'), [self.server])
        self.assertEqual(self.repository.filter_by_type('workstation'), [self.workstation])

    # Birden fazla filtre ölçütünün birlikte uygulanmasını test eder.
    def test_multi_filter(self):
        self.network.status = 'isolated'
        self.repository.add_many([self.server, self.workstation, self.network])
        self.assertEqual(self.repository.filter_assets(criticality='high', status='active', owner_unit='bilgi işlem'), [self.server])
        self.assertEqual(self.repository.filter_assets(status='retired'), [])

    # Geçersiz filtre değerlerinin reddedildiğini test eder.
    def test_invalid_filters(self):
        for criteria in ({'status': 'bad'}, {'criticality': 'bad'}, {'asset_type': 'bad'}, {'ip_address': '999.1.1.1'}):
            with self.subTest(criteria=criteria):
                with self.assertRaises(ValueError):
                    self.repository.filter_assets(**criteria)

    # Döndürülen listenin değiştirilmesinin envanteri etkilemediğini test eder.
    def test_list_independence(self):
        self.repository.add(self.server)
        result = self.repository.get_all()
        result.clear()
        self.assertEqual(self.repository.count(), 1)

<<<<<<< HEAD

=======
# Servisin iş kurallarını ve raporlama sonuçlarını test eder.
class TestAssetService(AssetFixture):
    # Her servis testi öncesinde örnek varlıkları envantere ekler.
    def setUp(self):
        super().setUp()
        self.repository.add_many([self.server, self.workstation, self.network])

    # Servisin geçerli bir repository gerektirdiğini test eder.
    def test_service_requires_repository(self):
        with self.assertRaises(TypeError):
            AssetService({})

    # Servis üzerinden varlık ekleme ve bulma işlemlerini test eder.
    def test_add_asset(self):
        self.repository.delete('SRV-001')
        self.assertIs(self.service.add_asset(self.server), self.server)
        self.assertIs(self.service.get_asset('SRV-001'), self.server)

    # Bulunmayan varlıklar için servis metotlarının None döndürdüğünü test eder.
    def test_missing_asset(self):
        for method in (self.service.get_asset, self.service.update_asset,
                       self.service.isolate_asset, self.service.restore_asset,
                       self.service.retire_asset, self.service.delete_asset,
                       self.service.calculate_asset_risk):
            with self.subTest(method=method.__name__):
                self.assertIsNone(method('missing'))

    # Geçerli güncellemenin varlık bilgilerine ve risk puanına etkisini test eder.
    def test_update_success(self):
        updated = self.service.update_asset('SRV-001', name='New server', is_updated=True)
        self.assertIs(updated, self.server)
        self.assertEqual(self.server.name, 'New server')
        self.assertEqual(self.server.calculate_risk_score(), 75)

    # Hatalı IP güncellemesinde bütün varlık bilgilerinin korunduğunu test eder.
    def test_update_invalid_ip_atomic(self):
        before = self.server.get_details()
        with self.assertRaises(ValueError):
            self.service.update_asset('SRV-001', name='Changed', ip_address='300.1.1.1')
        self.assertEqual(self.server.get_details(), before)

    # Hatalı boolean güncellemesinde varlık bilgilerinin korunduğunu test eder.
    def test_update_invalid_boolean_atomic(self):
        before = self.workstation.get_details()
        with self.assertRaises(TypeError):
            self.service.update_asset('WKS-001', username='changed', disk_encrypted=1)
        self.assertEqual(self.workstation.get_details(), before)

    # Kimlik, tür ve bilinmeyen alanların güncellenemediğini test eder.
    def test_update_read_only_fields(self):
        with self.assertRaises(TypeError):
            self.service.update_asset('SRV-001', **{'asset_id': 'NEW'})
        for changes in ({'asset_type': 'server'}, {'unknown': 1}):
            with self.subTest(changes=changes):
                with self.assertRaises(ValueError):
                    self.service.update_asset('SRV-001', **changes)
        self.assertEqual(self.server.asset_id, 'SRV-001')

    # Port sayılarının birlikte azaltılıp artırılabildiğini test eder.
    def test_update_ports_reduce_and_expand(self):
        self.service.update_asset('NET-001', port_count=8, unused_enabled_ports=4)
        self.assertEqual((self.network.port_count, self.network.unused_enabled_ports), (8, 4))
        self.service.update_asset('NET-001', unused_enabled_ports=30, port_count=48)
        self.assertEqual((self.network.port_count, self.network.unused_enabled_ports), (48, 30))

    # Geçersiz port güncellemesinde mevcut bilgilerin korunduğunu test eder.
    def test_update_ports_atomic(self):
        before = self.network.get_details()
        with self.assertRaises(ValueError):
            self.service.update_asset('NET-001', name='Changed', port_count=8, unused_enabled_ports=9)
        self.assertEqual(self.network.get_details(), before)

    # Varlığın izole edilmesini ve yeniden aktif duruma alınmasını test eder.
    def test_isolate_restore(self):
        self.assertIs(self.service.isolate_asset('SRV-001'), self.server)
        self.assertTrue(self.server.is_isolated())
        self.assertIs(self.service.restore_asset('SRV-001'), self.server)
        self.assertTrue(self.server.is_active())

    # Geçersiz durum geçişlerinin engellendiğini test eder.
    def test_invalid_transitions(self):
        with self.assertRaises(ValueError):
            self.service.restore_asset('SRV-001')
        self.service.isolate_asset('SRV-001')
        with self.assertRaises(ValueError):
            self.service.isolate_asset('SRV-001')
        self.assertTrue(self.server.is_isolated())

    # Kullanım dışı bırakma ve silme kurallarını test eder.
    def test_retire_and_delete(self):
        with self.assertRaises(ValueError):
            self.service.delete_asset('SRV-001')
        self.service.retire_asset('SRV-001')
        with self.assertRaises(ValueError):
            self.service.isolate_asset('SRV-001')
        with self.assertRaises(ValueError):
            self.service.retire_asset('SRV-001')
        self.assertIs(self.service.delete_asset('SRV-001'), self.server)
        self.assertIsNone(self.service.get_asset('SRV-001'))

    # Toplu izolasyon ve geri alma işlemlerinin başarısını test eder.
    def test_bulk_transitions_success(self):
        ids = ['SRV-001', 'WKS-001']
        self.assertEqual(self.service.isolate_many(ids), [self.server, self.workstation])
        self.assertTrue(self.server.is_isolated() and self.workstation.is_isolated())
        self.assertEqual(self.service.restore_many(ids), [self.server, self.workstation])
        self.assertTrue(self.server.is_active() and self.workstation.is_active())

    # Bulunmayan kimlik nedeniyle toplu izolasyonda mevcut durumun korunduğunu test eder.
    def test_bulk_missing_atomic(self):
        self.assertIsNone(self.service.isolate_many(['SRV-001', 'missing']))

        self.assertTrue(self.server.is_active())

    # Geçersiz durum içeren toplu izolasyonun uygulanmadığını test eder.
    def test_bulk_invalid_status_atomic(self):
        self.service.retire_asset('NET-001')
        with self.assertRaises(ValueError):
            self.service.isolate_many(['SRV-001', 'NET-001'])
        self.assertTrue(self.server.is_active())
        self.assertEqual(self.network.status, 'retired')

    # Hatalı toplu geri alma işleminde mevcut durumların korunduğunu test eder.
    def test_bulk_restore_atomic(self):
        self.service.isolate_asset('SRV-001')
        with self.assertRaises(ValueError):
            self.service.restore_many(['SRV-001', 'WKS-001'])
        self.assertTrue(self.server.is_isolated())
        self.assertTrue(self.workstation.is_active())

    # Tekrarlanan kimlik içeren toplu izolasyonun reddedildiğini test eder.
    def test_bulk_duplicate_atomic(self):
        with self.assertRaises(ValueError):
            self.service.isolate_many(['SRV-001', ' SRV-001 '])
        self.assertTrue(self.server.is_active())

    # Birime ve yüksek kritiklik düzeyine göre listelemeyi test eder.
    def test_unit_and_critical_listing(self):
        self.assertEqual(self.service.list_by_unit('bilgi işlem'), [self.server, self.network])
        self.assertEqual(self.service.list_critical_assets(), [self.server, self.network])

    # Risk seviyelerinin sınır değerlerine göre doğru belirlendiğini test eder.
    def test_risk_levels(self):
        for score, level in ((0, 'low'), (24, 'low'), (25, 'medium'), (49, 'medium'),
                             (50, 'high'), (74, 'high'), (75, 'very_high'), (100, 'very_high')):
            with self.subTest(score=score):
                self.assertEqual(self.service.get_risk_level(score), level)

    # Geçersiz risk puanlarının reddedildiğini test eder.
    def test_invalid_risk_scores(self):
        for score in (-1, 101):
            with self.subTest(score=score):
                with self.assertRaises(ValueError):
                    self.service.get_risk_level(score)
        with self.assertRaises(TypeError):
            self.service.get_risk_level(True)

    # Risk sıralamasını, eşik değerini ve bireysel risk hesabını test eder.
    def test_risk_ranking_and_threshold(self):
        self.assertEqual(self.service.rank_assets_by_risk(), [self.server, self.network, self.workstation])
        self.assertEqual(self.service.list_high_risk_assets(88), [self.server, self.network])
        self.assertEqual(self.service.calculate_asset_risk('NET-001'), 88)

    # Eşit risk puanlarında kimliğe göre sıralamayı test eder.
    def test_risk_ranking_tie(self):
        self.network.firmware_updated = True
        self.network.unused_enabled_ports = 0
        self.assertEqual(self.service.rank_assets_by_risk(), [self.server, self.network, self.workstation])

    # Kullanım dışı varlıkların risk sıralamasına ve ortalamaya etkisini test eder.
    def test_retired_risk_exclusion(self):
        self.service.retire_asset('SRV-001')
        self.assertEqual(self.service.rank_assets_by_risk(), [self.network, self.workstation])
        self.assertEqual(self.service.rank_assets_by_risk(True), [self.server, self.network, self.workstation])
        self.assertEqual(self.service.calculate_average_risk(), 64.0)
        self.assertEqual(self.service.calculate_average_risk(True), 76.0)

    # Genel envanter özetindeki varlık ve risk istatistiklerini test eder.
    def test_inventory_summary(self):
        self.service.retire_asset('SRV-001')
        summary = self.service.get_inventory_summary()
        self.assertEqual(summary['total_assets'], 3)
        self.assertEqual(summary['risk_asset_count'], 2)
        self.assertEqual(summary['average_risk'], 64.0)
        self.assertEqual(summary['high_risk_count'], 1)
        self.assertEqual(summary['criticality_counts'], {'low': 0, 'medium': 1, 'high': 2})

    # Varlıkların durum ve tür dağılımlarını test eder.
    def test_status_and_type_statistics(self):
        self.service.isolate_asset('NET-001')
        self.assertEqual(self.service.get_status_statistics(), {'active': 2, 'isolated': 1, 'retired': 0})
        self.assertEqual(self.service.get_type_statistics(), {'server': 1, 'workstation': 1, 'network_device': 1})

    # Birim bazlı envanter ve risk istatistiklerini test eder.
    def test_unit_summary(self):
        summary = self.service.get_unit_summary('BİLGİ İŞLEM')
        self.assertEqual(summary['total_assets'], 2)
        self.assertEqual(summary['average_risk'], 94.0)
        self.assertEqual(summary['high_risk_count'], 2)
        self.assertEqual(self.service.get_unit_summary('missing')['total_assets'], 0)

    # Birim bazlı risk raporunun doğruluğunu ve nesneden bağımsızlığını test eder.
    def test_risk_report(self):
        report = self.service.get_risk_report(owner_unit='bilgi işlem')
        self.assertEqual([row['asset_id'] for row in report], ['SRV-001', 'NET-001'])
        self.assertEqual(report[0]['risk_score'], 100)
        self.assertEqual(report[0]['risk_level'], 'very_high')
        self.assertEqual(report[0]['risk_factors'], self.server.get_risk_factors())
        report[0]['name'] = 'Changed'
        self.assertEqual(self.server.name, 'Web Sunucusu')

    # Boş envanterdeki risk raporu ve özet sonuçlarını test eder.
    def test_empty_risk_report(self):
        service = AssetService(AssetRepository())
        self.assertIsNone(service.calculate_average_risk())
        self.assertEqual(service.get_risk_report(), [])
        self.assertEqual(service.get_inventory_summary()['risk_asset_count'], 0)


# Ortak arayüz üzerinden farklı alt sınıfların davranışlarını test eder.
class TestPolymorphism(AssetFixture):
    # Farklı alt sınıfların ortak metot üzerinden kendi risklerini hesaplamasını test eder.
    def test_risk_dispatch(self):
        assets = [self.server, self.workstation, self.network]
        self.assertTrue(all(isinstance(asset, AssetBase) for asset in assets))
        self.assertEqual([asset.calculate_risk_score() for asset in assets], [100, 40, 88])

    # Farklı alt sınıfların kendilerine özgü ayrıntıları döndürmesini test eder.
    def test_details_dispatch(self):
        assets = [self.server, self.workstation, self.network]
        details = [asset.get_details() for asset in assets]
        self.assertEqual([row['asset_type'] for row in details], ['server', 'workstation', 'network_device'])
        self.assertIn('operating_system', details[0])
        self.assertIn('username', details[1])
        self.assertIn('port_count', details[2])

    # Alt sınıfların kendilerine özgü metinsel gösterimlerini test eder.
    def test_string_dispatch(self):
        self.assertIn('[Sunucu]', str(self.server))
        self.assertIn('[İş İstasyonu]', str(self.workstation))
        self.assertIn('[Ağ Cihazı]', str(self.network))
        
>>>>>>> 7582befa9472c11ca5fc499c8491f8350d47056f
if __name__ == '__main__':
    unittest.main()

