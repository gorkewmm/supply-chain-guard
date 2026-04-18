#  SupplyChainGuard

**Yazılım Tedarik Zinciri Güvenlik Analizörü**  
*Arasınav Projesi – Yazılım Güvenliği Dersi*

---

##  Proje Özeti

SupplyChainGuard, Python projelerinin `requirements.txt` bağımlılık dosyalarını analiz ederek **yazılım tedarik zinciri saldırılarına** karşı güvenlik taraması yapan bir araçtır.

**Tespit edilen tehditler:**
-  Bilinen güvenlik açıkları (CVE/GHSA) — OSV API
-  Typosquatting saldırıları (sahte paket adları)
-  Eski/bakımsız paketler
-  Kullanımdan kalkmış (deprecated) paketler
-  PyPI hash doğrulama

---

## Hızlı Başlangıç

### 1. Gereksinimler

- Python 3.10+
- İnternet bağlantısı (PyPI + OSV API)

### 2. Kurulum

```bash
git clone https://github.com/kullanici/supply-chain-guard
cd supply-chain-guard
pip install -r requirements.txt
```

### 3. Kullanım

```bash
# Temel tarama
python src/analyzer.py requirements.txt

# JSON çıktısıyla birlikte
python src/analyzer.py requirements.txt --json

# Özel çıktı dizini
python src/analyzer.py requirements.txt --output-dir ./my-reports --json
```

### 4. Çıkış Kodu

| Kod | Anlam |
|-----|-------|
| `0` | Temiz — zafiyet bulunamadı |
| `1` | Zafiyet var (LOW/MEDIUM/HIGH) |
| `2` | Kritik zafiyet tespit edildi |

---

## 🧪 Testleri Çalıştırma

```bash
# Birim testleri (ağ gerektirmez)
pytest tests/test_analyzer.py -v -m "not integration"

# Entegrasyon testleri (gerçek API çağrısı yapar)
pytest tests/test_analyzer.py -v -m integration

# Tüm testler
pytest tests/test_analyzer.py -v
```

**Beklenen çıktı (birim testleri):**
```
27 passed in 0.87s
```

---

##  Örnek Analiz Senaryosu

Test bağımlılık dosyası: `tests/test_requirements.txt`

```bash
python src/analyzer.py tests/test_requirements.txt --json
```

**Beklenen bulgular:**
- `requets==2.0.0` →  Typosquatting riski (`requests`'e benziyor)
- `urllib3==1.26.5` →  Deprecated
- `requests==2.31.0` → ✓ Güvenli

---

##  Mimari

```
supply-chain-guard/
├── src/
│   └── analyzer.py          # Ana analiz motoru
├── tests/
│   ├── test_analyzer.py     # Test senaryoları (27 test)
│   └── test_requirements.txt # Örnek bağımlılık (iyi+kötü karışımı)
├── reports/                 # Üretilen raporlar
├── requirements.txt         # Proje bağımlılıkları
└── README.md
```

### Modüller

| Modül | Açıklama |
|-------|----------|
| `levenshtein()` | Edit mesafesi hesabı |
| `check_typosquat()` | Typosquatting tespiti |
| `query_osv()` | Google OSV API zafiyeti sorgusu |
| `fetch_pypi_metadata()` | PyPI paket bilgisi |
| `verify_package_hash()` | SHA-256 hash doğrulama |
| `compute_risk_score()` | 0-100 arası risk skoru |
| `analyze_project()` | Tüm requirements analizi |

---

##  Güvenlik Notları

- Araç **salt okunur** çalışır; sisteme hiçbir paket yüklemez
- API anahtarı gerektirmez
- OSV ve PyPI API'leri ücretsiz, herkese açıktır

---

## Lisans

MIT License — Eğitim amaçlı proje
