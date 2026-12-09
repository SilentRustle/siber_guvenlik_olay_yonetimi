
from .base import AssetBase
from .implementations import ServerAsset, WorkstationAsset, NetworkDeviceAsset, AssetService
from .repository import AssetRepository


# Kurumu temsil eden altı örnek varlık oluşturur.
def create_sample_assets() -> list[AssetBase]:
    return [
        ServerAsset('SRV-001', 'Web Sunucusu', '192.168.1.10', 'Bilgi İşlem', 'high', 'Linux', False, False, True),
        ServerAsset('SRV-002', 'Dosya Sunucusu', '192.168.1.11', 'Muhasebe', 'medium', 'Windows Server', True, False, False),
        WorkstationAsset('WKS-001', 'Muhasebe PC', '192.168.1.20', 'Muhasebe', 'medium', 'accounting', True, False, True),
        WorkstationAsset('WKS-002', 'Üretim PC', '192.168.1.21', 'Üretim', 'low', 'operator', True, True, False),
        NetworkDeviceAsset('NET-001', 'Ana Switch', '192.168.1.30', 'Bilgi İşlem', 'high', 'switch', 48, 24, False),
        NetworkDeviceAsset('NET-002', 'Eski Router', '192.168.1.31', 'Bilgi İşlem', 'medium', 'router', 8, 2, True, status='retired'),
    ]


# Konsol çıktılarında yeni bir bölüm başlatır.
def print_section(title: str) -> None:
    print('\n' + '=' * 65)
    print(title)
    print('=' * 65)


# Farklı varlık türlerini ortak metotları üzerinden listeler.
def print_assets(assets: list[AssetBase]) -> None:
    if not assets:
        print('Varlık bulunamadı.')
        return
    for asset in assets:
        print(asset)
        print(f'  Birim: {asset.owner_unit} | IP: {asset.ip_address} | Durum: {asset.status}')


# Varlıkları servis üzerinden envantere kaydeder.
def load_assets(service: AssetService, assets: list[AssetBase]) -> None:
    for asset in assets:
        added = service.add_asset(asset)
        print(f'Envantere eklendi: {added.asset_id} - {added.name}')


# ID ile arama yaparak varlık ayrıntılarını ve bulunamama durumunu gösterir.
def demonstrate_lookup(service: AssetService) -> None:
    for asset_id in ('SRV-001', 'WKS-001', 'NET-001', 'UNKNOWN'):
        asset = service.get_asset(asset_id)
        if asset is None:
            print(f'{asset_id}: Varlık bulunamadı.')
            continue
        print(f'\n{asset_id} ayrıntıları:')
        for field, value in asset.get_details().items():
            print(f'  {field}: {value}')


# Birim, kritiklik ve durum filtrelerini örnekler.
def demonstrate_filters(repository: AssetRepository, service: AssetService) -> None:
    print_section('Bilgi İşlem birimindeki varlıklar')
    print_assets(service.list_by_unit('bilgi işlem'))
    print_section('Yüksek kritiklikli varlıklar')
    print_assets(service.list_critical_assets())
    print_section('Aktif ve yüksek kritiklikli varlıklar')
    print_assets(repository.filter_assets(status='active', criticality='high'))
    print_section('Adında PC geçen varlıklar')
    print_assets(repository.search_by_name('pc'))


# Her alt sınıfın risk hesabını ortak servis metodu üzerinden gösterir.
def demonstrate_risk(service: AssetService) -> None:
    print_section('Risk sıralaması (kullanım dışı varlıklar hariç)')
    for asset in service.rank_assets_by_risk():
        score = service.calculate_asset_risk(asset.asset_id)
        level = service.get_risk_level(score)
        print(f'{asset.asset_id}: {score}/100 | {level}')
    print(f'Ortalama risk: {service.calculate_average_risk()}')
    print_section('Risk puanı en az 50 olan varlıklar')
    print_assets(service.list_high_risk_assets(50))


# Geçerli ve hatalı güncellemelerde varlık durumunu karşılaştırır.
def demonstrate_updates(service: AssetService) -> None:
    print_section('Güvenlik iyileştirmeleri ve güvenli güncelleme')
    server = service.get_asset('SRV-001')
    before = server.calculate_risk_score()
    service.update_asset('SRV-001', is_updated=True, backup_enabled=True, internet_exposed=False)
    after = server.calculate_risk_score()
    print(f'{server.asset_id}: {before} -> {after} | Risk azalması: {before - after}')
    network = service.get_asset('NET-001')
    before = network.calculate_risk_score()
    service.update_asset('NET-001', port_count=24, unused_enabled_ports=4, firmware_updated=True)
    print(f'{network.asset_id}: {before} -> {network.calculate_risk_score()}')
    print(f'Etkin fakat kullanılmayan port oranı: {network.get_unused_port_ratio():.2%}')
    snapshot = server.get_details()
    try:
        service.update_asset('SRV-001', name='Hatalı kayıt', ip_address='300.1.1.1')
    except ValueError as error:
        print(f'Beklenen güncelleme hatası: {error}')
    print(f'Önceki bilgiler korundu: {server.get_details() == snapshot}')


# Tekil ve toplu izolasyon işlemlerini simülasyon kapsamında gösterir.
def demonstrate_isolation(repository: AssetRepository, service: AssetService) -> None:
    print_section('İzolasyon ve geri alma')
    asset = service.isolate_asset('WKS-001')
    print(f'{asset.asset_id}: {asset.status}')
    try:
        service.isolate_asset('WKS-001')
    except ValueError as error:
        print(f'Beklenen izolasyon hatası: {error}')
    asset = service.restore_asset('WKS-001')
    print(f'{asset.asset_id}: {asset.status}')
    ids = ['SRV-001', 'NET-001']
    print('Toplu izolasyon:')
    print_assets(service.isolate_many(ids))
    print(f'İzole varlık sayısı: {len(repository.filter_by_status("isolated"))}')
    print('Toplu geri alma:')
    print_assets(service.restore_many(ids))
    before = {asset.asset_id: asset.status for asset in repository.get_all()}
    try:
        service.isolate_many(['SRV-001', 'NET-002'])
    except ValueError as error:
        print(f'Beklenen toplu işlem hatası: {error}')
    after = {asset.asset_id: asset.status for asset in repository.get_all()}
    print(f'Tüm durumlar korundu: {before == after}')
    print(f'Olmayan varlıkla toplu işlem sonucu: {service.isolate_many(["SRV-001", "UNKNOWN"])}')
    print(f'Sunucunun durumu: {service.get_asset("SRV-001").status}')


# Yalnızca kullanım dışı varlıkların silinebildiğini örnekler.
def demonstrate_retirement(repository: AssetRepository, service: AssetService) -> None:
    print_section('Kullanım dışı bırakma ve silme')
    try:
        service.delete_asset('WKS-002')
    except ValueError as error:
        print(f'Beklenen silme hatası: {error}')
    asset = service.retire_asset('WKS-002')
    print(f'{asset.asset_id}: {asset.status}')
    try:
        service.restore_asset('WKS-002')
    except ValueError as error:
        print(f'Beklenen durum geçişi hatası: {error}')
    removed = service.delete_asset('WKS-002')
    print(f'Silinen varlık: {removed.asset_id}')
    print(f'Kayıt mevcut mu? {repository.exists(removed.asset_id)}')
    print(f'Kalan varlık sayısı: {repository.count()}')


# Tek bir özet sözlüğündeki envanter ve risk istatistiklerini yazdırır.
def print_summary(summary: dict) -> None:
    print(f'Toplam varlık: {summary["total_assets"]}')
    print(f'Risk analizindeki varlık: {summary["risk_asset_count"]}')
    print(f'Ortalama risk: {summary["average_risk"]}')
    print(f'Yüksek riskli varlık: {summary["high_risk_count"]}')
    for key in ('status_counts', 'type_counts', 'criticality_counts'):
        print(f'{key}:')
        for label, count in summary[key].items():
            print(f'  {label}: {count}')


# Kurum ve birim bazlı raporları, risk gerekçeleriyle birlikte gösterir.
def demonstrate_reports(service: AssetService) -> None:
    print_section('Güncel envanter özeti')
    print_summary(service.get_inventory_summary())
    print_section('Birim bazlı envanter özeti')
    for unit in ('Bilgi İşlem', 'Muhasebe', 'Üretim'):
        print(f'\nBirim: {unit}')
        print_summary(service.get_unit_summary(unit))
    print_section('Risk raporu ve risk faktörleri')
    for row in service.get_risk_report():
        print(f'{row["asset_id"]} - {row["name"]}: {row["risk_score"]}/100 ({row["risk_level"]})')
        for factor, points in (row['risk_factors'] or {}).items():
            print(f'  {factor}: {points}')
    print_section('Kullanım dışı varlıkların rapora etkisi')
    for include_retired in (False, True):
        summary = service.get_inventory_summary(include_retired=include_retired)
        print(f'Kullanım dışı dahil: {include_retired} | Varlık: {summary["risk_asset_count"]} | Ortalama: {summary["average_risk"]}')


# Temel senaryoya ek olarak gelişmiş servis işlemlerini çalıştırır.
def run_advanced_demo(repository: AssetRepository, service: AssetService) -> None:
    demonstrate_updates(service)
    demonstrate_isolation(repository, service)
    demonstrate_retirement(repository, service)
    demonstrate_reports(service)


# Modül 1 için bağımsız temel simülasyonu başlatır.
def run_demo() -> None:
    repository = AssetRepository()
    service = AssetService(repository)
    print_section('MODÜL 1 - VARLIK YÖNETİMİ (SİMÜLASYON)')
    load_assets(service, create_sample_assets())
    print_section(f'Envanter: {repository.count()} varlık')
    print_assets(repository.get_all())
    print_section('ID ile arama ve varlık ayrıntıları')
    demonstrate_lookup(service)
    demonstrate_filters(repository, service)
    demonstrate_risk(service)
    run_advanced_demo(repository, service)


if __name__ == '__main__':
    run_demo()
