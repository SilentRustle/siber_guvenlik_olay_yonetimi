import unittest

from app.modules.module_1.base import AssetBase
from app.modules.module_1.implementations import (
    ServerAsset, WorkstationAsset, NetworkDeviceAsset, AssetService,
)
from app.modules.module_1.repository import AssetRepository


# Her test için bağımsız örnek varlıklar oluşturur.
class AssetFixture(unittest.TestCase):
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
    def test_abstract_class(self):
        with self.assertRaises(TypeError):
            AssetBase('A', 'Name', '1.2.3.4', 'IT', 'low')

    def test_common_details(self):
        self.assertEqual(self.server.get_common_details(), {
            'asset_id': 'SRV-001', 'name': 'Web Sunucusu', 'ip_address': '192.168.1.10',
            'owner_unit': 'Bilgi İşlem', 'criticality': 'high', 'status': 'active',
        })

    def test_valid_ip_boundaries(self):
        for address in ('0.0.0.0', '255.255.255.255', ' 1.2.3.4 '):
            with self.subTest(address=address):
                self.assertEqual(AssetBase.validate_ip_address(address), address.strip())

    def test_invalid_ip_formats(self):
        for address in ('1.2.3', '1.2.3.4.5', '256.1.1.1', '01.2.3.4',
                        '1..2.3', '-1.2.3.4', 'a.2.3.4', '١.2.3.4', '1.2.3.0000'):
            with self.subTest(address=address):
                with self.assertRaises(ValueError):
                    self.server.ip_address = address
                self.assertEqual(self.server.ip_address, '192.168.1.10')

    def test_ip_wrong_type(self):
        with self.assertRaises(TypeError):
            self.server.ip_address = 1234

    def test_read_only_id(self):
        with self.assertRaises(AttributeError):
            self.server.asset_id = 'NEW'
        self.assertEqual(self.server.asset_id, 'SRV-001')

    def test_blank_fields(self):
        for field in ('name', 'owner_unit', 'criticality', 'status'):
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    setattr(self.server, field, '   ')

    def test_normalized_fields(self):
        self.server.name = '  New name  '
        self.server.criticality = ' LOW '
        self.server.status = ' ISOLATED '
        self.assertEqual(self.server.name, 'New name')
        self.assertEqual(self.server.criticality, 'low')
        self.assertTrue(self.server.is_isolated())
        self.assertFalse(self.server.is_active())
        self.assertFalse(self.server.is_critical())

    def test_invalid_choices(self):
        with self.assertRaises(ValueError):
            self.server.criticality = 'urgent'
        with self.assertRaises(ValueError):
            self.server.status = 'unknown'
        self.assertTrue(self.server.is_critical())
        self.assertTrue(self.server.is_active())

    def test_retired_terminal(self):
        self.server.status = 'retired'
        for status in ('active', 'isolated'):
            with self.subTest(status=status):
                with self.assertRaises(ValueError):
                    self.server.status = status
        self.assertEqual(self.server.status, 'retired')

    def test_class_methods(self):
        self.assertEqual(ServerAsset.get_valid_criticalities(), ('low', 'medium', 'high'))
        self.assertEqual(AssetBase.get_valid_statuses(), ('active', 'isolated', 'retired'))


# Sunucuya özgü özellikleri ve risk formülünü test eder.
class TestServerAsset(AssetFixture):
    def test_risk_factors(self):
        self.assertEqual(self.server.get_risk_factors(), {
            'criticality': 40, 'missing_updates': 25,
            'internet_exposure': 20, 'missing_backup': 15,
        })
        self.assertEqual(self.server.calculate_risk_score(), 100)

    def test_security_improvements(self):
        self.server.is_updated = True
        self.assertEqual(self.server.calculate_risk_score(), 75)
        self.server.internet_exposed = False
        self.assertEqual(self.server.calculate_risk_score(), 55)
        self.server.backup_enabled = True
        self.assertEqual(self.server.calculate_risk_score(), 40)

    def test_boolean_validation(self):
        for field in ('backup_enabled', 'is_updated', 'internet_exposed'):
            with self.subTest(field=field):
                with self.assertRaises(TypeError):
                    setattr(self.server, field, 1)

    def test_operating_system(self):
        self.server.operating_system = ' Windows '
        self.assertEqual(self.server.operating_system, 'Windows')
        with self.assertRaises(ValueError):
            self.server.operating_system = ''

    def test_dictionary_roundtrip(self):
        data = self.server.get_details()
        copy = ServerAsset.from_dict(data)
        self.assertIsNot(copy, self.server)
        self.assertEqual(copy.get_details(), data)
        self.assertEqual(copy.calculate_risk_score(), 100)

    def test_dictionary_missing_field(self):
        data = self.server.get_details()
        del data['operating_system']
        with self.assertRaises(ValueError):
            ServerAsset.from_dict(data)

    def test_dictionary_unknown_field(self):
        data = self.server.get_details()
        data['unknown'] = True
        with self.assertRaises(ValueError):
            ServerAsset.from_dict(data)


# İş istasyonunun güvenlik kontrollerini test eder.
class TestWorkstationAsset(AssetFixture):
    def test_initial_risk(self):
        self.assertEqual(self.workstation.calculate_risk_score(), 40)
        self.assertEqual(self.workstation.get_risk_factors()['missing_disk_encryption'], 15)

    def test_admin_and_antivirus_risk(self):
        self.workstation.has_admin_privileges = True
        self.assertEqual(self.workstation.calculate_risk_score(), 60)
        self.workstation.antivirus_enabled = False
        self.assertEqual(self.workstation.calculate_risk_score(), 85)
        self.workstation.disk_encrypted = True
        self.assertEqual(self.workstation.calculate_risk_score(), 70)

    def test_username_validation(self):
        with self.assertRaises(ValueError):
            self.workstation.username = ' '
        self.assertEqual(self.workstation.username, 'user')

    def test_boolean_validation(self):
        for field in ('antivirus_enabled', 'disk_encrypted', 'has_admin_privileges'):
            with self.subTest(field=field):
                with self.assertRaises(TypeError):
                    setattr(self.workstation, field, 'True')

    def test_dictionary_roundtrip(self):
        data = self.workstation.get_details()
        copy = WorkstationAsset.from_dict(data)
        self.assertEqual(copy.get_details(), data)
        self.assertEqual(copy.calculate_risk_score(), 40)

    def test_wrong_dictionary_type(self):
        data = self.workstation.get_details()
        data['asset_type'] = 'server'
        with self.assertRaises(ValueError):
            WorkstationAsset.from_dict(data)


# Ağ cihazının port ilişkisini ve risk hesaplamasını test eder.
class TestNetworkDeviceAsset(AssetFixture):
    def test_port_ratio_and_risk(self):
        self.assertEqual(self.network.get_unused_port_ratio(), 0.5)
        self.assertEqual(self.network.calculate_risk_score(), 88)

    def test_firmware_improvement(self):
        self.network.firmware_updated = True
        self.assertEqual(self.network.calculate_risk_score(), 52)
        self.network.unused_enabled_ports = 0
        self.assertEqual(self.network.calculate_risk_score(), 40)

    def test_port_boundaries(self):
        self.network.unused_enabled_ports = 24
        self.assertEqual(self.network.calculate_risk_score(), 100)
        self.network.unused_enabled_ports = 0
        self.assertEqual(self.network.calculate_risk_score(), 75)

    def test_invalid_total_ports(self):
        for value in (0, -1, 11):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    self.network.port_count = value
        self.assertEqual(self.network.port_count, 24)

    def test_invalid_unused_ports(self):
        for value in (-1, 25):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    self.network.unused_enabled_ports = value
        self.assertEqual(self.network.unused_enabled_ports, 12)

    def test_port_types(self):
        for field in ('port_count', 'unused_enabled_ports'):
            for value in (True, 2.5, '24'):
                with self.subTest(field=field, value=value):
                    with self.assertRaises(TypeError):
                        setattr(self.network, field, value)

    def test_firmware_type(self):
        with self.assertRaises(TypeError):
            self.network.firmware_updated = 0

    def test_dictionary_roundtrip(self):
        data = self.network.get_details()
        copy = NetworkDeviceAsset.from_dict(data)
        self.assertEqual(copy.get_details(), data)
        self.assertEqual(copy.calculate_risk_score(), 88)


# Sözlük tabanlı envanter işlemlerini test eder.
class TestAssetRepository(AssetFixture):
    def test_empty_repository(self):
        self.assertEqual(self.repository.count(), 0)
        self.assertEqual(self.repository.get_all(), [])
        self.assertIsNone(self.repository.find_by_id('missing'))
        self.assertFalse(self.repository.exists('missing'))

    def test_add_and_find(self):
        self.repository.add(self.server)
        self.assertIs(self.repository.find_by_id(' SRV-001 '), self.server)
        self.assertTrue(self.repository.exists('SRV-001'))
        self.assertEqual(self.repository.count(), 1)

    def test_duplicate_id(self):
        self.repository.add(self.server)
        with self.assertRaises(ValueError):
            self.repository.add(ServerAsset.from_dict(self.server.get_details()))
        self.assertIs(self.repository.find_by_id('SRV-001'), self.server)

    def test_wrong_asset_type(self):
        with self.assertRaises(TypeError):
            self.repository.add({'asset_id': 'A'})
        self.assertEqual(self.repository.count(), 0)

    def test_duplicate_ip_allowed(self):
        self.workstation.ip_address = self.server.ip_address
        self.repository.add_many([self.server, self.workstation])
        self.assertEqual(self.repository.find_by_ip(self.server.ip_address), [self.server, self.workstation])

    def test_delete(self):
        self.repository.add(self.server)
        self.assertIs(self.repository.delete('SRV-001'), self.server)
        self.assertFalse(self.repository.exists('SRV-001'))

    def test_delete_missing(self):
        with self.assertRaises(KeyError):
            self.repository.delete('missing')

    def test_bulk_add_success(self):
        self.repository.add_many((self.server, self.workstation, self.network))
        self.assertEqual(self.repository.get_all(), [self.server, self.workstation, self.network])

    def test_bulk_existing_id_atomic(self):
        self.repository.add(self.server)
        with self.assertRaises(ValueError):
            self.repository.add_many([self.workstation, self.server])
        self.assertEqual(self.repository.get_all(), [self.server])

    def test_bulk_repeated_id_atomic(self):
        with self.assertRaises(ValueError):
            self.repository.add_many([self.server, self.workstation, self.server])
        self.assertEqual(self.repository.count(), 0)

    def test_bulk_invalid_object_atomic(self):
        self.repository.add(self.server)
        with self.assertRaises(TypeError):
            self.repository.add_many([self.workstation, None])
        self.assertEqual(self.repository.get_all(), [self.server])

    def test_filter_status_and_criticality(self):
        self.network.status = 'isolated'
        self.repository.add_many([self.server, self.workstation, self.network])
        self.assertEqual(self.repository.filter_by_status('ISOLATED'), [self.network])
        self.assertEqual(self.repository.filter_by_criticality('high'), [self.server, self.network])

    def test_filter_unit_name_and_type(self):
        self.repository.add_many([self.server, self.workstation, self.network])
        self.assertEqual(self.repository.filter_by_unit('BİLGİ İŞLEM'), [self.server, self.network])
        self.assertEqual(self.repository.search_by_name('SUNUCU'), [self.server])
        self.assertEqual(self.repository.filter_by_type('workstation'), [self.workstation])

    def test_multi_filter(self):
        self.network.status = 'isolated'
        self.repository.add_many([self.server, self.workstation, self.network])
        self.assertEqual(self.repository.filter_assets(criticality='high', status='active', owner_unit='bilgi işlem'), [self.server])
        self.assertEqual(self.repository.filter_assets(status='retired'), [])

    def test_invalid_filters(self):
        for criteria in ({'status': 'bad'}, {'criticality': 'bad'}, {'asset_type': 'bad'}, {'ip_address': '999.1.1.1'}):
            with self.subTest(criteria=criteria):
                with self.assertRaises(ValueError):
                    self.repository.filter_assets(**criteria)

    def test_list_independence(self):
        self.repository.add(self.server)
        result = self.repository.get_all()
        result.clear()
        self.assertEqual(self.repository.count(), 1)

# Servisin iş kurallarını ve raporlama sonuçlarını test eder.
class TestAssetService(AssetFixture):
    def setUp(self):
        super().setUp()
        self.repository.add_many([self.server, self.workstation, self.network])

    def test_service_requires_repository(self):
        with self.assertRaises(TypeError):
            AssetService({})

    def test_add_asset(self):
        self.repository.delete('SRV-001')
        self.assertIs(self.service.add_asset(self.server), self.server)
        self.assertIs(self.service.get_asset('SRV-001'), self.server)

    def test_missing_asset(self):
        for method in (self.service.get_asset, self.service.update_asset,
                       self.service.isolate_asset, self.service.restore_asset,
                       self.service.retire_asset, self.service.delete_asset,
                       self.service.calculate_asset_risk):
            with self.subTest(method=method.__name__):
                self.assertIsNone(method('missing'))

    def test_update_success(self):
        updated = self.service.update_asset('SRV-001', name='New server', is_updated=True)
        self.assertIs(updated, self.server)
        self.assertEqual(self.server.name, 'New server')
        self.assertEqual(self.server.calculate_risk_score(), 75)

    def test_update_invalid_ip_atomic(self):
        before = self.server.get_details()
        with self.assertRaises(ValueError):
            self.service.update_asset('SRV-001', name='Changed', ip_address='300.1.1.1')
        self.assertEqual(self.server.get_details(), before)

    def test_update_invalid_boolean_atomic(self):
        before = self.workstation.get_details()
        with self.assertRaises(TypeError):
            self.service.update_asset('WKS-001', username='changed', disk_encrypted=1)
        self.assertEqual(self.workstation.get_details(), before)

    def test_update_read_only_fields(self):
        with self.assertRaises(TypeError):
            self.service.update_asset('SRV-001', **{'asset_id': 'NEW'})
        for changes in ({'asset_type': 'server'}, {'unknown': 1}):
            with self.subTest(changes=changes):
                with self.assertRaises(ValueError):
                    self.service.update_asset('SRV-001', **changes)
        self.assertEqual(self.server.asset_id, 'SRV-001')

    def test_update_ports_reduce_and_expand(self):
        self.service.update_asset('NET-001', port_count=8, unused_enabled_ports=4)
        self.assertEqual((self.network.port_count, self.network.unused_enabled_ports), (8, 4))
        self.service.update_asset('NET-001', unused_enabled_ports=30, port_count=48)
        self.assertEqual((self.network.port_count, self.network.unused_enabled_ports), (48, 30))

    def test_update_ports_atomic(self):
        before = self.network.get_details()
        with self.assertRaises(ValueError):
            self.service.update_asset('NET-001', name='Changed', port_count=8, unused_enabled_ports=9)
        self.assertEqual(self.network.get_details(), before)

    def test_isolate_restore(self):
        self.assertIs(self.service.isolate_asset('SRV-001'), self.server)
        self.assertTrue(self.server.is_isolated())
        self.assertIs(self.service.restore_asset('SRV-001'), self.server)
        self.assertTrue(self.server.is_active())

    def test_invalid_transitions(self):
        with self.assertRaises(ValueError):
            self.service.restore_asset('SRV-001')
        self.service.isolate_asset('SRV-001')
        with self.assertRaises(ValueError):
            self.service.isolate_asset('SRV-001')
        self.assertTrue(self.server.is_isolated())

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

    def test_bulk_transitions_success(self):
        ids = ['SRV-001', 'WKS-001']
        self.assertEqual(self.service.isolate_many(ids), [self.server, self.workstation])
        self.assertTrue(self.server.is_isolated() and self.workstation.is_isolated())
        self.assertEqual(self.service.restore_many(ids), [self.server, self.workstation])
        self.assertTrue(self.server.is_active() and self.workstation.is_active())

    def test_bulk_missing_atomic(self):
        self.assertIsNone(self.service.isolate_many(['SRV-001', 'missing']))

        self.assertTrue(self.server.is_active())

    def test_bulk_invalid_status_atomic(self):
        self.service.retire_asset('NET-001')
        with self.assertRaises(ValueError):
            self.service.isolate_many(['SRV-001', 'NET-001'])
        self.assertTrue(self.server.is_active())
        self.assertEqual(self.network.status, 'retired')

    def test_bulk_restore_atomic(self):
        self.service.isolate_asset('SRV-001')
        with self.assertRaises(ValueError):
            self.service.restore_many(['SRV-001', 'WKS-001'])
        self.assertTrue(self.server.is_isolated())
        self.assertTrue(self.workstation.is_active())

    def test_bulk_duplicate_atomic(self):
        with self.assertRaises(ValueError):
            self.service.isolate_many(['SRV-001', ' SRV-001 '])
        self.assertTrue(self.server.is_active())

    def test_unit_and_critical_listing(self):
        self.assertEqual(self.service.list_by_unit('bilgi işlem'), [self.server, self.network])
        self.assertEqual(self.service.list_critical_assets(), [self.server, self.network])

    def test_risk_levels(self):
        for score, level in ((0, 'low'), (24, 'low'), (25, 'medium'), (49, 'medium'),
                             (50, 'high'), (74, 'high'), (75, 'very_high'), (100, 'very_high')):
            with self.subTest(score=score):
                self.assertEqual(self.service.get_risk_level(score), level)

    def test_invalid_risk_scores(self):
        for score in (-1, 101):
            with self.subTest(score=score):
                with self.assertRaises(ValueError):
                    self.service.get_risk_level(score)
        with self.assertRaises(TypeError):
            self.service.get_risk_level(True)

    def test_risk_ranking_and_threshold(self):
        self.assertEqual(self.service.rank_assets_by_risk(), [self.server, self.network, self.workstation])
        self.assertEqual(self.service.list_high_risk_assets(88), [self.server, self.network])
        self.assertEqual(self.service.calculate_asset_risk('NET-001'), 88)

    def test_risk_ranking_tie(self):
        self.network.firmware_updated = True
        self.network.unused_enabled_ports = 0
        self.assertEqual(self.service.rank_assets_by_risk(), [self.server, self.network, self.workstation])

    def test_retired_risk_exclusion(self):
        self.service.retire_asset('SRV-001')
        self.assertEqual(self.service.rank_assets_by_risk(), [self.network, self.workstation])
        self.assertEqual(self.service.rank_assets_by_risk(True), [self.server, self.network, self.workstation])
        self.assertEqual(self.service.calculate_average_risk(), 64.0)
        self.assertEqual(self.service.calculate_average_risk(True), 76.0)

    def test_inventory_summary(self):
        self.service.retire_asset('SRV-001')
        summary = self.service.get_inventory_summary()
        self.assertEqual(summary['total_assets'], 3)
        self.assertEqual(summary['risk_asset_count'], 2)
        self.assertEqual(summary['average_risk'], 64.0)
        self.assertEqual(summary['high_risk_count'], 1)
        self.assertEqual(summary['criticality_counts'], {'low': 0, 'medium': 1, 'high': 2})

    def test_status_and_type_statistics(self):
        self.service.isolate_asset('NET-001')
        self.assertEqual(self.service.get_status_statistics(), {'active': 2, 'isolated': 1, 'retired': 0})
        self.assertEqual(self.service.get_type_statistics(), {'server': 1, 'workstation': 1, 'network_device': 1})

    def test_unit_summary(self):
        summary = self.service.get_unit_summary('BİLGİ İŞLEM')
        self.assertEqual(summary['total_assets'], 2)
        self.assertEqual(summary['average_risk'], 94.0)
        self.assertEqual(summary['high_risk_count'], 2)
        self.assertEqual(self.service.get_unit_summary('missing')['total_assets'], 0)

    def test_risk_report(self):
        report = self.service.get_risk_report(owner_unit='bilgi işlem')
        self.assertEqual([row['asset_id'] for row in report], ['SRV-001', 'NET-001'])
        self.assertEqual(report[0]['risk_score'], 100)
        self.assertEqual(report[0]['risk_level'], 'very_high')
        self.assertEqual(report[0]['risk_factors'], self.server.get_risk_factors())
        report[0]['name'] = 'Changed'
        self.assertEqual(self.server.name, 'Web Sunucusu')

    def test_empty_risk_report(self):
        service = AssetService(AssetRepository())
        self.assertIsNone(service.calculate_average_risk())
        self.assertEqual(service.get_risk_report(), [])
        self.assertEqual(service.get_inventory_summary()['risk_asset_count'], 0)


# Ortak arayüz üzerinden farklı alt sınıfların davranışlarını test eder.
class TestPolymorphism(AssetFixture):
    def test_risk_dispatch(self):
        assets = [self.server, self.workstation, self.network]
        self.assertTrue(all(isinstance(asset, AssetBase) for asset in assets))
        self.assertEqual([asset.calculate_risk_score() for asset in assets], [100, 40, 88])

    def test_details_dispatch(self):
        assets = [self.server, self.workstation, self.network]
        details = [asset.get_details() for asset in assets]
        self.assertEqual([row['asset_type'] for row in details], ['server', 'workstation', 'network_device'])
        self.assertIn('operating_system', details[0])
        self.assertIn('username', details[1])
        self.assertIn('port_count', details[2])

    def test_string_dispatch(self):
        self.assertIn('[Sunucu]', str(self.server))
        self.assertIn('[İş İstasyonu]', str(self.workstation))
        self.assertIn('[Ağ Cihazı]', str(self.network))
        
if __name__ == '__main__':
    unittest.main()

