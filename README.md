# Siber Güvenlik Olay Yönetim Sistemi

**Ekip:** 15 - `<Init phase>`
**Ders:** Nesne Yönelimli Programlama (Hitit Üniversitesi, 2026-2027 Güz)

Bir kurumun bilişim varlıklarını, bu varlıklardaki güvenlik zafiyetlerini, yaşanan güvenlik olaylarını ve bu olaylara yapılan müdahaleleri yöneten, dört modülden oluşan bir Python uygulamasıdır. Veriler bellekte tutulur; dışarıdan bir veritabanı veya servis kullanılmaz.

## Üyeler ve Modüller

| Üye | GitHub | Modül |
|-----|--------|-------|
| Sümeyye Ebrar Baş | [doubleengineer](https://github.com/doubleengineer) | module_1 - Varlık Yönetimi (asset) |
| Mehmet Yıldırım | [SilentRustle](https://github.com/SilentRustle) | module_2 - Zafiyet Yönetimi (vulnerability) |
| Sena Kozan | [sena-kozan](https://github.com/sena-kozan) | module_3 - Olay Yönetimi (incident) |
| Büşra Özdoğru | [Busra-vip](https://github.com/Busra-vip) | module_4 - Müdahale Yönetimi (response) |

## Bağımlılıklar

- **Python 3.15.2** (proje bu sürümle geliştirilmiş ve test edilmiştir).
- **Ek kütüphane kullanılmamıştır.** Yalnızca Python ile birlikte gelen standart kütüphane (`abc`, `datetime`, `unittest` vb.) kullanılır.

## Çalıştırma

1. Projeyi indirin ve proje klasörüne girin:
   ```bash
   git clone https://github.com/SilentRustle/siber_guvenlik_olay_yonetimi.git
   cd siber_guvenlik_olay_yonetimi
   ```

   Sonraki bütün komutlar bu klasörde (`main.py` dosyasının bulunduğu klasör) çalıştırılır.

2. Entegrasyon senaryosu:
   ```bash
   python main.py
   ```

3. Modül demoları (her modül diğerlerinden bağımsız çalışır):
   ```bash
   python -m app.modules.module_1.demo
   python -m app.modules.module_2.demo
   python -m app.modules.module_3.demo
   python -m app.modules.module_4.demo
   ```
   Demolar paket içinde göreli import kullandığı için `python app/modules/module_2/demo.py` biçiminde değil, yukarıdaki gibi `-m` ile çalıştırılmalıdır.

4. Testlerin tamamı:
   ```bash
   python -m unittest discover tests -v
   ```

   Tek bir modülün testleri:
   ```bash
   python -m unittest tests.test_module_1 -v
   python -m unittest tests.test_module_2 -v
   python -m unittest tests.test_module_3 -v
   python -m unittest tests.test_module_4 -v
   ```

## Entegrasyon Senaryosu

`main.py` aşağıdaki adımları sırayla çalıştırır:

1. Varlık envantere eklenir (module_1).
2. Bu varlık için zafiyet kaydı açılır; envanterde olmayan bir varlığa kayıt açılamaz (module_2 → module_1).
3. Olay önceliği, varlığın kritikliği dikkate alınarak hesaplanır (module_3 → module_1).
4. Müdahale görevi tamamlanınca olay kapatılabilir; gerekirse varlık izole edilir (module_4 → module_3, module_1).

Modüller birbirlerini doğrudan import etmez. Bir modülün ihtiyaç duyduğu diğer modülün servisi `main.py` içinde oluşturulup ona dışarıdan verilir. Bu sayede her modülün demosu ve testleri diğer modüllerden bağımsız çalışır.

## Kim Neyi Yazdı

- **Sümeyye Ebrar Baş** – module_1: `base.py` (AssetBase), `implementations.py` içindeki ServerAsset, WorkstationAsset, NetworkDeviceAsset ve AssetService sınıfları, `repository.py` (AssetRepository), `demo.py`; `tests/test_module_1.py`
- **Mehmet Yıldırım** – module_2: `base.py` (VulnerabilityBase), `implementations.py` içindeki SoftwareVulnerability, ConfigurationVulnerability, WeakPasswordVulnerability ve VulnerabilityService sınıfları, `repository.py` (VulnerabilityRepository), `demo.py`, `__init__.py`; `tests/test_module_2.py`; `main.py`; proje iskeleti (klasör yapısı, `README.md`)
- **Sena Kozan** – module_3: `base.py` (IncidentBase), `implementations.py` içindeki `<alt sınıf adları>`, `repository.py` (IncidentRepository), `demo.py`; `tests/test_module_3.py`
- **Büşra Özdoğru** – module_4: `base.py` (ResponseActionBase), `implementations.py` içindeki ContainmentAction, EradicationAction, RecoveryAction ve ResponseService sınıfları, `repository.py` (ResponseRepository), `demo.py`; `tests/test_module_4.py`
