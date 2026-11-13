# Siber Güvenlik Olay Yönetim Sistemi

**Ekip:** 15 - `<Init phase>`
**Ders:** Nesne Yönelimli Programlama (Hitit Üniversitesi, 2026-2027 Güz)

## Üyeler ve Modüller

| Üye | GitHub | Modül |
|-----|--------|-------|
| Sümeyye Ebrar Baş | [doubleengineer](https://github.com/doubleengineer) | module_1 - Varlık Yönetimi (asset) |
| Mehmet Yıldırım | [SilentRustle](https://github.com/SilentRustle) | module_2 - Zafiyet Yönetimi (vulnerability) |
| Sena Kozan | [sena-kozan](https://github.com/sena-kozan) | module_3 - Olay Yönetimi (incident) |
| Büşra Özdoğru | [Busra-vip](https://github.com/Busra-vip) | module_4 - Müdahale Yönetimi (response) |

## Bağımlılıklar

- Python 3.15 (https://www.python.org/downloads/)
- Ek kütüphane kullanılmamıştır. Testler Python ile birlikte gelen `unittest` modülüyle yazılmıştır, ayrıca bir kurulum gerekmez.

## Çalıştırma

Aşağıdaki komutlar proje kök klasöründe (`main.py` dosyasının bulunduğu klasör) çalıştırılır.

1. Entegrasyon senaryosu:
   ```bash
   python main.py
   ```
2. Modül demoları:
   ```bash
   python -m app.modules.module_1.demo
   python -m app.modules.module_2.demo
   python -m app.modules.module_3.demo
   python -m app.modules.module_4.demo
   ```
3. Testlerin tamamı:
   ```bash
   python -m unittest discover tests -v
   ```
   Tek bir modülün testleri:
   ```bash
   python -m unittest tests.test_module_2 -v
   ```

## Kim Neyi Yazdı

- Sümeyye Ebrar Baş - module_1: ...
- Mehmet Yıldırım - module_2: ...
- Sena Kozan - module_3: ...
- Büşra Özdoğru - module_4: ...
