# WebSec Forge (Türkçe Rehber & Mimari Anlatım)

[English Documentation](README.md)

**WebSec Forge**, Python ile yazılmış modüler bir HTTP güvenlik başlığı, TLS/SSL, HTML ve yapılandırma analiz aracıdır. Pasif ve isteğe bağlı aktif kontroller yapar, çoklu hedefleri paralel olarak tarar, sonuçları **Rich** ile renkli terminal tablolarına basar ve **JSON**, **Markdown** veya etkileşimli **HTML** raporu olarak dışa aktarır.

---

## 1. Genel Mimari

Proje, her modülün tek bir sorumluluğu üstlendiği katmanlı bir `src/` paket yapısına sahiptir:

```mermaid
flowchart TD
    User["Kullanıcı / CLI"] --> Main["main.py"]
    Main --> CLI["cli.py\n(Argüman Okuma & Çıkış Kodu)"]
    CLI --> Scanner["scanner.py\n(ThreadPoolExecutor & Orkestrasyon)"]
    Scanner --> Client["http_client.py\n(URL Doğrulama & HTTP GET)"]
    Client -->|"requests.Response"| Scanner
    Scanner --> Headers["analyzers/headers.py\n(Başlıklar, Cookie, CORS)"]
    Scanner --> TLS["analyzers/tls.py\n(SSL/TLS Sertifika & Protokol)"]
    Scanner --> HTML["analyzers/html_checks.py\n(SRI, Mixed Content, Form)"]
    Scanner --> Disc["analyzers/discovery.py\n(security.txt, .git, .env)"]
    Headers & TLS & HTML & Disc -->|"list[Finding]"| Scanner
    Scanner -->|"list[ScanResult]"| CLI
    CLI --> Reporter["reporting/reporter.py\n(Rich Konsol / JSON / MD / HTML)"]
    Reporter --> Output["Terminal / reports/*.json / *.md / *.html"]
```

---

## 2. Tarama Akışı (Sequence Diagram)

```mermaid
sequenceDiagram
    autonumber
    actor U as Kullanıcı
    participant CLI as cli.py
    participant SC as scanner.py
    participant HC as http_client.py
    participant AN as analyzers/*
    participant RP as reporting/reporter.py

    U->>CLI: python -m websecforge.cli -u https://example.com --discover
    CLI->>SC: scan_targets(targets, ..., max_workers=5)
    SC->>HC: fetch_url(target, timeout, verify)
    HC->>HC: validate_url(target)
    HC-->>SC: requests.Response (veya RuntimeError/ValueError)
    alt İstek başarılıysa
        SC->>AN: analyze_security_headers + analyze_tls + analyze_html_security + analyze_discovery
        AN-->>SC: list[Finding] (önem sırasına göre sıralı)
        SC-->>CLI: ScanResult(ok=True, findings=...)
    else İstek başarısızsa
        SC-->>CLI: ScanResult(ok=False, error=...)
    end
    CLI->>RP: print_console_report(results)
    RP-->>U: Rich tablo ve özet paneli basar
    opt --output verildiyse
        CLI->>RP: save_report(results, path, fmt)
    end
```

---

## 3. Veri Modelleri (Class Diagram)

```mermaid
classDiagram
    class Finding {
        +str title
        +str severity
        +str description
        +str evidence
        +str recommendation
        +str url
        +__post_init__() None
        +to_dict() dict
    }

    class ScanResult {
        +str target
        +str final_url
        +Optional~int~ status_code
        +Optional~int~ elapsed_ms
        +list~str~ redirects
        +list~Finding~ findings
        +Optional~str~ error
        +ok() bool
        +count_by_severity() dict~str, int~
        +highest_severity() Optional~str~
        +to_dict() dict
    }

    ScanResult "1" o-- "*" Finding : içerir
```

---

## 4. Dosya Dosya Proje Anlatımı

| Dosya | Sorumluluk |
| :--- | :--- |
| `pyproject.toml` | Paket ayarları, bağımlılıklar (`requests`, `rich`) ve `websecforge` CLI tanımı. |
| `src/websecforge/main.py` | `cli.main()` fonksiyonunu çağırıp çıkış kodunu işletim sistemine iletir. |
| `src/websecforge/cli.py` | `-u/--url`, `-f/--file`, `--probe-cors`, `--discover`, `--no-tls`, `--no-html`, `--workers`, `--timeout`, `--insecure`, `-o/--output`, `--format` bayraklarını yönetir. |
| `src/websecforge/scanner.py` | Yanıt süresini (`elapsed_ms`) ölçer, tüm analizörleri çalıştırır ve `ThreadPoolExecutor` ile paralel toplu tarama yapar. |
| `src/websecforge/http_client.py` | URL doğrulaması (`http`/`https`, geçerli host, boşluksuz) yapar; ağ/SSL hatalarını `RuntimeError` olarak normalize eder. |
| `src/websecforge/analyzers/headers.py` | Eksik/zayıf başlıklar, HSTS, CSP, bilgi ifşası, eski başlıklar, pasif/aktif CORS, cookie güvenliği ve HTTPS downgrade kontrolleri. |
| `src/websecforge/analyzers/tls.py` | SSL/TLS sertifika geçerliliği, bitiş süresi (30 gün uyarısı / süresi dolmuş) ve eski TLS protokolü (`TLSv1.0`, `TLSv1.1`, `SSLv3`) kontrolü. |
| `src/websecforge/analyzers/html_checks.py` | HTML yanıtlarında mixed content (`http://` script), üçüncü parti scriptlerde eksik SRI (`integrity`) ve düz HTTP form/parola gönderimi tespiti. |
| `src/websecforge/analyzers/discovery.py` | `--discover` ile `/.well-known/security.txt`, açık `/.git/HEAD` ve `/.env` dosyalarının kontrolü. |
| `src/websecforge/reporting/reporter.py` | Rich renkli konsol tablosu (`print_console_report`) ve `json` / `md` / filtrelenebilir `html` rapor çıktısı. |
| `tests/` | `test_headers.py`, `test_new_analyzers.py` ve `test_scanner.py` birim testleri. |

---

## 5. Güvenlik Kontrolleri Özeti

```mermaid
flowchart LR
    Target["Hedef URL"] --> H["headers.py\n(Başlıklar, HSTS, CSP, Cookie, CORS, Transport)"]
    Target --> T["tls.py\n(Sertifika Süresi, Güven, Eski TLS)"]
    Target --> HC["html_checks.py\n(Mixed Content, SRI, Güvensiz Form)"]
    Target -. "--discover ile" .-> D["discovery.py\n(security.txt, .git/HEAD, .env)"]
    H -. "--probe-cors ile" .-> CA["check_cors_reflection\n(Aktif Origin Yansıma Testi)"]
```

### Temel Tasarım İlkeleri
1. **Yokluk Otomatik Zafiyet Değildir:** Eksik başlıklar kesin açık değil, yapılandırma incelemesi gerektiren `info`/`low`/`medium` bulgudur.
2. **Değer Analizi:** HSTS'de `max-age=0`, CSP'de `'unsafe-inline'` veya `'unsafe-eval'` gibi zayıf ayarlar yakalanır.
3. **Bağlam ve Gürültü Azaltma:** JSON/resim gibi HTML olmayan yanıtlarda `html_only` başlıklar aranmaz; CSP içinde `frame-ancestors` varsa `X-Frame-Options` atlanır; HSTS ve TLS kontrolleri yalnızca `https://` için çalışır.
4. **Hassas Veri Gizliliği:** Cookie değerleri `<redacted>` olarak maskelenir ve `.env` içerikleri rapora yazılmaz.

---

## 6. Kurulum, Kullanım ve Testler

```bash
# Sanal ortamı aktif et ve bağımlılıkları kur
source .venv/bin/activate
pip install -r requirements.txt

# Tekil URL taraması (Rich renkli tablo çıktısı)
PYTHONPATH=src python -m websecforge.cli -u https://example.com

# Aktif CORS + discovery ile tarama ve etkileşimli HTML rapor kaydetme
PYTHONPATH=src python -m websecforge.cli -u https://example.com --probe-cors --discover -o reports/scan.html --format html

# Dosyadan paralel toplu tarama (10 worker) ve JSON rapor
PYTHONPATH=src python -m websecforge.cli -f targets.txt --workers 10 -o reports/scan.json --format json

# Tüm birim testlerini çalıştırma
PYTHONPATH=src python -m unittest discover -s tests -v
```
