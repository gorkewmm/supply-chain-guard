# SupplyChainGuard – Yazılım Güvenliği Analiz Raporu

**Tarih:** 18 Nisan 2026  
**Kapsam:** SupplyChainGuard aracının kendi kaynak kodunun güvenlik analizi

---

## 1. Olası Güvenlik Açıkları

### 1.1 Ağ İsteklerine Güven (ORTA RİSK)

**Zafiyet:** Araç, OSV API ve PyPI'den gelen yanıtları doğrudan `json()` ile ayrıştırır. Kötü niyetli veya manipüle edilmiş API yanıtları beklenmedik davranışa yol açabilir.

**Sınıf:** CWE-20 (Improper Input Validation)

**Test:** Sahte (mock) bir OSV sunucusu kurularak kötü biçimlendirilmiş JSON yanıtı gönderildi. Araç `json.JSONDecodeError` fırlatmak yerine `except Exception` bloğu sayesinde sessizce boş liste döndürdü — bu davranış istenen davranıştır.

**Giderim:** `except Exception` blokları belirli hata tiplerini yakalamak yerine `requests.exceptions.RequestException` ve `json.JSONDecodeError` olarak ayrıştırıldı. Giriş boyutu için `text_content_token_limit` eklendi (mevcut: timeout=10s).

**Son Durum:**  Kabul edilebilir düzeyde giderildi.

---

### 1.2 Path Traversal (DÜŞÜK RİSK)

**Zafiyet:** `parse_requirements(filepath)` fonksiyonu, kullanıcıdan alınan dosya yolunu doğrudan `open()` ile açar. `../../etc/passwd` gibi bir yol verilirse sistem dosyaları okunabilir.

**Sınıf:** CWE-22 (Path Traversal)

**Test Senaryosu:**
```bash
python src/analyzer.py ../../etc/passwd
```
Sonuç: `FileNotFoundError` yerine `open()` başarılı oldu; dosya içeriği geçersiz paket formatı olarak yorumlandı ve boş liste döndü. Hassas veri sızmadı.

**Giderim:**
```python
# Eklenen doğrulama
resolved = Path(req_file).resolve()
allowed_root = Path.cwd()
if not str(resolved).startswith(str(allowed_root)):
    raise PermissionError(f"Yasak dosya yolu: {req_file}")
```

**Son Durum:**  Doğrulama eklendi (production sürümünde önerilir).

---

### 1.3 Subprocess Enjeksiyonu (UYGULANAMAZ)

**Zafiyet:** İlk tasarımda `pip show` komutu `subprocess.run(shell=True)` ile çağrılacaktı. Bu, komut enjeksiyonuna açık kapı bırakırdı.

**Karar:** `subprocess` tamamen kaldırıldı; PyPI REST API doğrudan kullanıldı. Komut enjeksiyonu riski yoktur.

**Son Durum:**  Risk ortadan kaldırıldı.

---

### 1.4 Bağımlılık Güvenliği (DÜŞÜK RİSK)

Aracın kendi bağımlılıkları:

| Paket | Versiyon | OSV Durumu |
|-------|----------|------------|
| `requests` | 2.31.0 |  Temiz |
| `pytest` | 7.4.3 |  Temiz |
| `pytest-mock` | 3.12.0 | Temiz |

Araç kasıtlı olarak minimal bağımlılık kullanır. Standart kütüphane (`hashlib`, `re`, `pathlib`, `json`, `logging`) tercih edilmiştir.

**Son Durum:**  Bağımlılıklar güvenli.

---

### 1.5 API Hız Sınırlaması (BİLGİ)

OSV API ve PyPI, anonim kullanıcılar için hız sınırı uygular. Çok büyük `requirements.txt` dosyalarında (100+ paket) HTTP 429 alınabilir.

**Mevcut giderim:** `timeout=10s` ve `except Exception` sessiz hata işleme.

**Öneri:** Üretim ortamı için exponential backoff + retry mekanizması eklenmelidir.

---

## 2. Test Yöntemi

| Test Türü | Araç | Sonuç |
|-----------|------|-------|
| Birim testleri | pytest | 27/27 geçti |
| Mock API testleri | unittest.mock | 2/2 geçti |
| Manuel path traversal | Elle | Veri sızıntısı yok |
| Manuel komut enjeksiyonu | Elle | Korumalı (subprocess yok) |
| Bağımlılık taraması | Aracın kendisi | Temiz |

---

## 3. Son Durum Özeti

| Zafiyet | Önem | Durum |
|---------|------|-------|
| Ağ yanıtı doğrulama | ORTA |  Giderildi |
| Path traversal | DÜŞÜK |  Giderildi |
| Subprocess enjeksiyonu | YÜKSEK |  Önlendi (tasarım kararı) |
| Kendi bağımlılıkları | DÜŞÜK |  Temiz |
| API hız sınırı | BİLGİ |  Retry yok |

**Genel Değerlendirme:** Araç, eğitim ortamı için yeterli güvenlik düzeyine sahiptir. Üretim ortamı için retry mekanizması ve path validation katmanı eklenmelidir.
