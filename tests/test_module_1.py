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
if __name__ == '__main__':
    unittest.main()
