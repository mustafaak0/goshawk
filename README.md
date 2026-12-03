# Goshawk

**Ağ saldırı yolu (attack path) analizi.** Goshawk ağının *modelini* okur: bölgeler (zone), hostlar, servisler, güvenlik duvarı kuralları, hostlarda saklanan kimlik bilgileri ve korunması gereken varlıklar. Sonra bir saldırganın giriş noktasından bu varlıklara ulaşabileceği **her yolu** çıkarır. Her adım MITRE ATT&CK ile eşlenir, her yolun bir başarı olasılığı ve risk skoru vardır, ve araç "en çok riski hangi düzeltme kaldırıyor?" sorusunu what-if analiziyle yanıtlar.

[![CI](https://github.com/mustafaak0/goshawk/actions/workflows/ci.yml/badge.svg)](https://github.com/mustafaak0/goshawk/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen)](pyproject.toml)

## Neden?

Pcap çözümleyicileri geçmişe bakar: *yakalanan trafikte ne oldu?* Goshawk olasıya bakar: **bu ağa bugün saldırılsa, saldırgan hangi kapılardan girer ve hangi varlıklara ulaşır?**

Bu soru genellikle beyaz tahtada, herkesin kafasındaki farklı bir ağ resmiyle cevaplanır. Goshawk o resmi yazılı bir modele dönüştürür ve hesaplamayı yapar:

```
model.json   bölgeler, hostlar, servisler, kurallar, kimlik bilgileri, varlıklar, saldırganlar
    |
    v
güvenlik duvarı simülasyonu     kim, hangi hostun hangi portuna ulaşabilir?
    |
    v
saldırı grafiği                 ulaşılabilen her servis nasil kullanilabilir?
                                (exploit, çalınmış kimlik bilgisi, kimliksiz erisim, brute-force, ...)
    |
    v
en iyi yollar                   en olasidan başlayarak; gereksiz dolambaçlar ayiklanir
    |
    v
what-if                         her düzeltme tek başina uygulanir, kalan risk ölçülür
    |
    +------------+---------------------+------------+
  terminal    Markdown + Mermaid      JSON        DOT
```

Yolun her adımı *neden* mümkün olduğunun kanıtını taşır: trafiğe izin veren kural, kullanılan kimlik bilgisi, istismar edilen açıklık. Böylece "riskli" değil, *gerekçeli* bir çıktı elde edersiniz.

## Özellikler

- **Model tabanlı saldırı grafiği** - hostlar, servisler, saklanan kimlik bilgileri, açıklıklar ve varlıklar arasındaki ilişkiden otomatik üretilir
- **Güvenlik duvarı simülasyonu** - sıralı kurallar (ilk eşleşme kazanır), bölge içi politika ve varsayılan politika; her adım trafiğe izin veren kuralı gösterir
- **12 saldırı adımı türü** - istismar, kimlik doğrulama atlatma, kimliksiz servis, varsayılan hesap, çalınmış kimlik bilgisi, brute-force, phishing, drive-by, ayrıcalık yükseltme, yerel okuma; her biri MITRE ATT&CK ile eşlenmiş
- **Best-first arama** - yollar başarı olasılığına göre sıralanır, dolambaçlı kopyalar ayıklanır
- **Risk skoru** - adım olasılıklarının çarpımı × varlık etkisi
- **What-if düzeltme sıralaması** - "bu yamayı vurursam kaç puan düşer?" sorusuna sayısal cevap
- **14 statik bulgu kodu** - segmentation hataları ve hijyen sorunları (internet'e açık SSH, kimliksiz yedek servisi, düz LAN segmenti, ...)
- **Beş çıktı biçimi** - terminal, Markdown (GitHub'da doğrudan çizilen Mermaid diyagramıyla), JSON, Graphviz DOT, Mermaid
- **CI kapısı** - `--fail-on high` gibi bir eşikle modeli deponuzda tutup kritik yol çıktığında build'i kırın
- **Sıfır bağımlılık** - Python 3.10 ve üzeri, tek paket

## Hızlı başlangıç

```bash
git clone https://github.com/mustafaak0/goshawk
cd goshawk
pip install .            # veya hiç kurmadan: python -m goshawk ...

goshawk paths examples/corp-network.json            # saldırı yolları
goshawk fix   examples/corp-network.json            # düzeltme sıralaması (what-if)
goshawk check examples/corp-network.json            # segmentation ve hijyen bulguları
goshawk surface examples/corp-network.json          # host başına erişim yüzeyi
goshawk report examples/corp-network.json --format markdown -o report.md
```

## Örnek çıktı

`examples/corp-network.json`, bilinçli olarak birkaç hata içeren küçük bir kurumsal ağdır (DMZ, Active Directory'li ofis LAN'ı, veri bölgesi, yönetim bölgesi).

```
goshawk 0.1.0 - attack path analysis
Model   : corp-lab (examples/corp-network.json)
Scale   : 5 zones, 11 hosts, 15 services, 4 assets, 1 attacker entries, 10 firewall rules
Policy  : default deny, intra-zone allow
Result  : 12 paths to 4 of 4 assets | worst risk critical

ASSETS
  Risk          Score  Asset               Impact    Paths  Location
  CRITICAL         77  customer-pii        5/5       2      db01:5432  Customer PII database
  MEDIUM           26  ad-database         5/5       4      dc01  Active Directory database
  MEDIUM           23  backups             4/5       3      backup01:873  Server backups
  MEDIUM           20  finance-shares      4/5       3      fs01:445  Finance department shares

ATTACK PATHS

[CRITICAL 77/100] customer-pii - Customer PII database
  db01:5432, impact 5/5, 2 path(s) found
  Names, addresses and payment details of every customer.

  Path 1 of 2  from External attacker  p=0.77  risk 77  ATT&CK T1190, T1078, T1552.001
    1. exploit              0.90  Exploit Log4Shell RCE on web01:443 (https)
          Remote code execution in the Java logging library used by the web application; a public
          exploit exists. Runs code as user. Traffic allowed by rule 'web-https'.
    2. stolen-credential    0.85  Read Customer PII database from db01:5432 (postgres) with 'db-app-password' from web01
          Secret 'db-app-password' (password) is stored on web01, readable with user privilege. Traffic
          allowed by rule 'dmz-to-db'.
  ... 1 more path(s); raise --top to list them
```

*(Çıktı ilk varlıktan sonra kısaltıldı.)*

What-if bölümü işleri ilginçleştirir. `goshawk fix --top 6` çıktısından:

```
REMEDIATION RANKING (each fix applied on its own, everything else unchanged)
  Risk cut  Steps  Protects              Risk after the fix                Fix
        55  2      -                     customer-pii 77->22               [segment] Block dmz -> db01:5432 (tcp/5432)
        55  2      -                     customer-pii 77->22               [secret] Remove or scope down secret 'db-app-password' on web01 (it grants access to db01:5432)
        55  10     -                     customer-pii 77->22               [patch] Upgrade log4j to 2.17.1+ on web01
        39  1      -                     customer-pii 77->38               [segment] Block internet -> web01:443 (tcp/443)
        26  8      ad-database           ad-database 26->0                 [segment] Block lan -> dc01:445 (tcp/445)
        23  9      backups               backups 23->0                     [hardening] Require authentication for rsync on backup01:873
```

Dikkat edin: web sunucusunu internet'e kapatmak sadece 39 puan düşürüyor, çünkü saldırgan SSH'i brute-force edilmiş `web02`'den DMZ içinden `web01`'e ulaşmaya devam ediyor. PrintNightmare'i yamalamak ise **hiç** risk düşürmüyor, çünkü yönetici iş istasyonundaki domain admin hash'i aynı kapıyı açıyor. Bu içgörüler tek bir düzeltmeye bakınca görünmez.

Tam rapor: [`examples/corp-network-report.md`](examples/corp-network-report.md) (Mermaid diyagramı dahil). Aynı ağın düzeltilmiş hali: [`examples/corp-network-hardened.json`](examples/corp-network-hardened.json) - dört varlıktan üçü erişilmez, biri bilinçli olarak kabul edilmiş kalıntı risk.

## Komutlar

| Komut | Ne yapar |
|---|---|
| `goshawk paths MODEL` | Her varlığa giden saldırı yollarını listeler (`text`, `markdown`, `json`, `dot`, `mermaid`) |
| `goshawk fix MODEL` | Düzeltmeleri kaldırdıkları riske göre sıralar |
| `goshawk check MODEL` | Modeldeki segmentation hatalarını ve hijyen sorunlarını raporlar |
| `goshawk surface MODEL` | Host başına servisler, erişilebilirlik, saklanan kimlik bilgileri, grafikteki yeri |
| `goshawk report MODEL` | Hepsi: yollar, düzeltmeler, bulgular ve diyagram |
| `goshawk techniques` | Aracın tanıdığı adım türleri, varsayılan olasılıkları ve ATT&CK eşlemeleri |

Sık kullanılan seçenekler:

```bash
--attacker insider        # yolları tek bir saldırgan girişinden ara
--asset customer-pii      # tek bir varlığı raporla (tekrarlanabilir)
--top 5                   # raporda varlık başına gösterilecek yol sayısı
--max-paths 20            # varlık başına enumerate edilen yol sayısı (varsayılan 10)
--max-depth 8             # yol başına en fazla adım
--fail-on high            # herhangi bir varlık bu seviyedeyse çıkış kodu 1 (CI kapısı)
-o rapor.md               # stdout yerine dosyaya yaz
```

Modeller hatalıysa araç ilk hatada durmaz; bulduğu **tüm** sorunları konumlarıyla listeler ve çıkış kodu 2 döner:

```
goshawk: 2 problem(s) in network.json:
  - hosts[web01].zone refers to unknown zone 'dmzz'
  - rules[10] refers to unknown zone or host 'web01'
```

## Risk skoru

```
başarı olasılığı = adım olasılıklarının çarpımı
risk = 100 × olasılık × etki / 5
```

| Seviye | Aralık |
|---|---|
| critical | 60 - 100 |
| high | 35 - 59 |
| medium | 12 - 34 |
| low | 1 - 11 |
| not reachable | 0 |

Olasılıklar ölçüm değil, **modelleme varsayımıdır**: yolları birbiriyle karşılaştırılabilir kılmaya yarar. Varsayılanlar `goshawk techniques` ile görülür; her açıklık için `likelihood` alanıyla, her host için ayrı ayrı değiştirilebilir. Sizin tehdit modeliniz farklıysa modeli değiştirin, araç uyum sağlar.

## Model formatı

Model bir JSON dosyası. Tam referans: [`docs/model-format.md`](docs/model-format.md). Özü şu beş sorudur:

1. **Ağ neye benziyor?** `zones`, `hosts`, her hostun `services`'leri
2. **Kim nereye ulaşabilir?** `rules` (sıralı; ilk eşleşme kazanır) ve `policy`
3. **Bir servis nasıl kullanılabilir?** `vulns`, `auth`, `default_creds`, `remote_exec`
4. **Ele geçirilen bir host neyi açar?** `secrets` (kimlik bilgisi ve neye erişimi var), `local_vulns`
5. **Ne korunmalı?** `assets` (etkili varlıklar) ve `attackers` (giriş noktaları)

```json
{
  "name": "corp-lab",
  "policy": { "default": "deny", "intra_zone": "allow" },
  "zones": [
    { "id": "internet", "trust": 0 },
    { "id": "dmz", "trust": 1 },
    { "id": "data", "trust": 3 }
  ],
  "vulns": {
    "CVE-2021-44228": { "name": "Log4Shell RCE", "type": "rce", "likelihood": 0.9, "fix": "Upgrade log4j" }
  },
  "hosts": [
    {
      "id": "web01", "zone": "dmz",
      "services": [{ "name": "https", "port": 443, "auth": "none", "vulns": ["CVE-2021-44228"] }],
      "secrets": [{ "id": "db-password", "grants": [{ "host": "db01", "port": 5432 }] }]
    },
    { "id": "db01", "zone": "data", "services": [{ "name": "postgres", "port": 5432, "auth": "password" }] }
  ],
  "rules": [
    { "id": "web-in", "from": "internet", "to": "web01", "port": 443 },
    { "id": "web-db", "from": "dmz", "to": "db01", "port": 5432 }
  ],
  "assets": [{ "id": "customer-pii", "host": "db01", "port": 5432, "impact": 5, "label": "Customer PII" }]
}
```

`attackers` yazılmazsa saldırgan `internet` bölgesine yerleştirilir. Siber insider'ı modellemek için `{"id": "insider", "zone": "lan"}`, ele geçirilmiş bir hostdan başlamak için `{"id": "x", "host": "ws01"}` yazın.

## Bulgu kodları

| Kod | Şiddet | Anlamı |
|---|---|---|
| `asset-without-auth` | critical | Bir varlık kimlik doğrulaması olmadan sunuluyor |
| `unauthenticated-remote-exec` | critical | Kimliksiz erişilen servis kod çalıştırıyor |
| `exposed-admin-port` | high | Yönetim protokolü güvenilmeyen bir bölgeden erişilebiliyor |
| `vulnerable-service-exposed` | high | Açıklıklı servis bir saldırgan girişinden erişilebiliyor |
| `default-credentials` | high | Servis hâlâ varsayılan hesabı kabul ediyor |
| `credential-pivot` | high / low | Herhangi bir kullanıcının okuyabildiği kimlik bilgisi başka hostlarda kod çalıştırıyor / veri açıyor |
| `guessable-passwords` | medium | Hesap kilitleme ve MFA olmadığı için şifre tahmin edilebiliyor |
| `unauthenticated-service` | medium | Güvenilir bir bölgedeki servis kimlik doğrulaması istemiyor |
| `entry-vector-exposure` | medium | Phishing'le ele geçirilen kullanıcı doğrudan kimlik bilgisi veya varlık elde ediyor |
| `flat-segment` | medium | Aynı bölgedeki hostlar birbirlerinin uzaktan çalıştırma servislerine ulaşabiliyor |
| `internet-exposed-service` | low | Servis internet'ten erişilebilir (DMZ'deyse beklenen durum) |
| `service-runs-as-root` | low | İstismar edilince doğrudan root yetkisi veriyor |
| `unrestricted-rule` | low | Port kısıtı olmayan, her şeye izin veren kural |
| `auth-unspecified` | info | Servisin kimlik doğrulaması modellenmemiş |

## Varsayımlar ve sınırlar

- **Modeliniz kadar iyi.** Goshawk envanter toplamaz; zona, kural ve kimlik bilgilerini siz yazarsınız. Modelde olmayan bir yol görülmez.
- **Tek yönlü (monoton) saldırgan.** Saldırgan hiçbir şey kaybetmez; bu yüzden dolambaçlı yollar ayıklanır ve grafik küçük kalır. Gizlilik, iz bırakma, alarm tetikleme modellenmez.
- **Olasılıklar bağımsızdır** ve çarpılır. Gerçekte adımlar birbirine bağlıdır.
- **Bir düzeltme tek başına değerlendirilir.** İki düzeltmenin birlikte etkisi (örneğin PrintNightmare *ve* hash sorunu) ölçülmez; `fix` çıktısında riski sıfıra düşürmeyen düzeltmeleri birlikte okuyun.
- **Zaman ve durum yoktur.** Kural değişikliklerinin geçmişi, bakım pencereleri, kullanıcı davranışı yoktur.
- Yalnızca **savunma amaçlı** bir analiz aracıdır: hiçbir paket göndermez, hiçbir ağa bağlanmaz.

## English

**Goshawk computes network attack paths from a model of your network.** You describe zones, hosts, services, firewall rules, credentials stored on hosts and the assets worth protecting; it enumerates every path an attacker can take from an entry point to an asset, maps each step to MITRE ATT&CK, scores every path by success probability and impact, and ranks remediations by the risk they actually remove. Ships with terminal, Markdown (with a Mermaid diagram), JSON and Graphviz output, 14 static segmentation/hygiene checks, a `--fail-on` gate for CI, and three example networks. Zero dependencies, Python 3.10+. Start with [`examples/corp-network.json`](examples/corp-network.json) and the [sample report](examples/corp-network-report.md).

## Yol haritası

- [ ] Aynı anda birden fazla düzeltmenin what-if'i (kombine senaryolar)
- [ ] Modeli CSV / tablodan üretme
- [ ] Varlık bazlı özel olasılık ayarları (tehdit profilleri)
- [ ] YAML girdisi

Katkılar memnuniyetle karşılanır. Bir hata bulduysanız ya da model formatı bir gerçek dünya durumunu ifade edemiyorsa lütfen issue açın.

## Lisans

[MIT](LICENSE)
