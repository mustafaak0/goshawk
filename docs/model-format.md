# Model formatı

Bu belge Goshawk'ın okuduğu JSON modelinin tüm alanlarını açıklar. Amacı referans olmak; modeli nasıl kuracağınıza dair yöntem için [`saldiri-yollari-rehberi.md`](saldiri-yollari-rehberi.md) dosyasına bakın.

Tam örnekler: [`../examples/corp-network.json`](../examples/corp-network.json), [`../examples/corp-network-hardened.json`](../examples/corp-network-hardened.json), [`../examples/flat-lan.json`](../examples/flat-lan.json).

## İçindekiler

- [Üst düzey alanlar](#üst-düzey-alanlar)
- [Bölgeler: `zones`](#bölgeler-zones)
- [Hostlar: `hosts`](#hostlar-hosts)
- [Servisler](#servisler)
- [Kimlik bilgileri: `secrets`](#kimlik-bilgileri-secrets)
- [Açıklıklar: `vulns`](#açıklıklar-vulns)
- [Güvenlik duvarı: `rules` ve `policy`](#güvenlik-duvarı-rules-ve-policy)
- [Varlıklar: `assets`](#varlıklar-assets)
- [Saldırganlar: `attackers`](#saldırganlar-attackers)
- [Doğrulama kuralları](#doğrulama-kuralları)

## Üst düzey alanlar

| Alan | Zorunlu | Açıklama |
|---|---|---|
| `name` | hayır | Modelin adı; rapor başlığında görünür |
| `description` | hayır | Serbest açıklama |
| `policy` | hayır | Varsayılan ve bölge içi politika (aşağıya bakın) |
| `zones` | **evet** | Bölgelerin listesi; en az bir tane olmalı |
| `vulns` | hayır | Açıklıklar; kimliğe göre dizinlenmiş nesne |
| `hosts` | hayır | Hostların listesi |
| `assets` | hayır | Korunacak varlıkların listesi |
| `rules` | hayır | Güvenlik duvarı kuralları; sıra önemlidir |
| `attackers` | hayır | Saldırgan giriş noktaları; yazılmazsa `internet` bölgesine bir dış saldırgan yerleştirilir |

Bilinmeyen alanlar hata vermez; araç bunları uyarı olarak raporlar ve yok sayar.

## Bölgeler: `zones`

```json
{ "id": "dmz", "label": "DMZ", "trust": 1 }
```

| Alan | Varsayılan | Açıklama |
|---|---|---|
| `id` | - | Benzersiz kimlik. Harf, rakam, `-`, `_`, `.` kullanılabilir; host kimlikleriyle **aynı ad alanını** paylaşır |
| `label` | `id` | Raporlarda gösterilecek ad |
| `trust` | `0` | 0-5 arası güven seviyesi. Yalnızca iki yerde kullanılır: `trust: 0` olan bölgeden gelen saldırgan "dış saldırgan" sayılır ve `trust >= 2` bölgedeki kimliksiz servisi bulgu olarak raporlanır |

## Hostlar: `hosts`

```json
{
  "id": "web01",
  "zone": "dmz",
  "ip": "192.0.2.10",
  "os": "linux",
  "label": "Public web server",
  "criticality": 4,
  "services": [ ... ],
  "secrets": [ ... ],
  "local_vulns": ["VULN-SUDO-VIM"],
  "entry_vectors": ["phishing"],
  "tags": ["public"]
}
```

| Alan | Varsayılan | Açıklama |
|---|---|---|
| `id` | - | Benzersiz kimlik (bölgelerle aynı ad alanı) |
| `zone` | - | Hostun bulunduğu bölge |
| `ip` | boş | Bilgi amaçlı |
| `os` | boş | Bilgi amaçlı |
| `label` | boş | Raporda gösterilecek ad |
| `criticality` | `3` | 1-5; bilgi amaçlı |
| `services` | `[]` | Dinleyen servisler |
| `secrets` | `[]` | Hostta saklanan kimlik bilgileri |
| `local_vulns` | `[]` | Hosttaki yerel ayrıcalık yükseltme açıklıkları (`vulns` içinde `type: "privesc"` olanlar) |
| `entry_vectors` | `[]` | Kullanıcıyı hedefleyen giriş yolları: `phishing`, `spearphishing-link`, `drive-by` |
| `tags` | `[]` | Serbest etiketler |

Aynı hostta aynı port + protokol ikilisi yalnızca bir kez kullanılabilir.

## Servisler

```json
{
  "name": "smb",
  "port": 445,
  "proto": "tcp",
  "auth": { "method": "ntlm", "lockout": true, "mfa": false },
  "default_creds": false,
  "remote_exec": true,
  "runs_as": "root",
  "exec_as": "root",
  "vulns": ["CVE-2021-34527"]
}
```

| Alan | Varsayılan | Açıklama |
|---|---|---|
| `name` | `port-PORT` | Servisin adı |
| `port` | - | 1-65535 |
| `proto` | `tcp` | `tcp`, `udp` veya `icmp` |
| `auth` | bilinmiyor | Aşağıda açıklanmış nesne; kısayol olarak dizgi de kabul edilir (`"auth": "none"`) |
| `default_creds` | `false` | Servis satıcının varsayılan hesabını hâlâ kabul ediyor |
| `remote_exec` | `false` | Bu servise geçerli bir kimlik bilgisiyle girmek hostta kod çalıştırmayı sağlıyor mu (SSH, SMB, WinRM, RDP gibi) |
| `runs_as` | `user` | Servisin hesabının ayrıcalığı; servisteki bir **açıklık istismar edilince** kazanılan seviye |
| `exec_as` | `user` | Servise **geçerli bir kimlik bilgisiyle girilince** kod çalıştırmak için gereken en düşük ayrıcalık |
| `vulns` | `[]` | Servisteki açıklıklar (`vulns` içinde `rce` veya `auth-bypass` türündekiler) |

`runs_as` ve `exec_as` farkı önemli olabilir. Örnekler:

- **SSH**, normal kullanıcı: `"remote_exec": true, "exec_as": "user"` - herhangi bir hesap kabuk verir.
- **SMB / PSExec**: `"remote_exec": true, "exec_as": "root"` - yalnızca yönetici hesabı kod çalıştırır; normal kullanıcının hash'i paylaşımları okur ama kabuk vermez.
- **Web uygulaması** (`www-data` olarak): `"runs_as": "user"` - istismar kullanıcı ayrıcalığı verir.
- **Etki alanı denetleyicisindeki Spooler** (`SYSTEM`): `"runs_as": "root"`.

### `auth` nesnesi

| Alan | Varsayılan | Açıklama |
|---|---|---|
| `method` | `unknown` | `none`, `anonymous`, `password`, `key`, `ntlm`, `kerberos`, `certificate`, `token`, `unknown` |
| `lockout` | bilinmiyor | Parola denemelerinde hesap kilitleniyor mu |
| `mfa` | `false` | Çok faktörlü kimlik doğrulama var mı |

Anlamları:

- `none` / `anonymous`: servis kimlik doğrulaması istemiyor. Ulaşabilen herkes kullanabilir (`no-auth` adımı).
- `password` + `lockout: false` + `mfa: false`: parola tahmin edilebilir (`brute-force` adımı, olasılık 0.5).
- `password` + `lockout: true` (veya `lockout` yazılmamış): brute-force **varsayılmaz**. Aracın her parolalı servisi kırılabilir saymaması için bilerek böyle davranır; kırılabilir olduğunu düşünüyorsanız bunu açıkça yazın.
- `method` ne olursa olsun, o servise geçerli bir `secrets` kaydı varsa `stolen-credential` adımı doğar.
- `auth` hiç yazılmazsa servis ne açık ne kırılabilir sayılır ve `auth-unspecified` bulgusuyla hatırlatılır.

## Kimlik bilgileri: `secrets`

Bir secret, bir hostta saklanan ve başka bir serviste geçerli olan kimlik malzemesidir. Saldırgan hostu `privilege` ile belirtilen seviyede ele geçirince bu secret'ı kullanabilir.

```json
{
  "id": "db-app-password",
  "kind": "password",
  "privilege": "user",
  "grants": [{ "host": "db01", "port": 5432, "privilege": "user" }],
  "note": "Application connection string in a config file"
}
```

| Alan | Varsayılan | Açıklama |
|---|---|---|
| `id` | - | Host içinde benzersiz; raporlarda `host/id` olarak görünür |
| `kind` | `password` | `password`, `key`, `hash`, `token`, `certificate`. ATT&CK eşlemesini etkiler (örneğin SMB'de `hash` → Pass the Hash) |
| `privilege` | `user` | Secret'ı okumak için gereken ayrıcalık. `root` yaparsanız yalnızca root ayak basma noktası kullanabilir |
| `grants` | - | Bu secret'ın geçerli olduğu yerler; en az bir tane olmalı |
| `note` | boş | Serbest açıklama |

Bir `grant`:

| Alan | Zorunlu | Açıklama |
|---|---|---|
| `host` | evet | Hedef host |
| `port` | hayır | Hedef servis. Yazılmazsa hostun tüm servislerini kapsar |
| `privilege` | hayır | Bu kimlik bilgisi hedefteki ayrıcalığı. Yazılmazsa servisin `exec_as` değeri kabul edilir |

`privilege`, `remote_exec`'li servislerde belirleyicidir: hedef serviste `exec_as: "root"` varsa ve grant `privilege: "user"` ise saldırgan veriye ulaşır ama kod çalıştıramaz.

## Açıklıklar: `vulns`

```json
{
  "CVE-2021-44228": {
    "name": "Log4Shell RCE",
    "type": "rce",
    "likelihood": 0.9,
    "mitre": "T1190",
    "fix": "Upgrade log4j to 2.17.1+ on web01",
    "description": "Remote code execution in the Java logging library."
  }
}
```

| Alan | Zorunlu | Açıklama |
|---|---|---|
| `type` | evet | `rce` (uzaktan kod çalıştırma), `auth-bypass` (kimlik doğrulamayı atlatma) veya `privesc` (yerel ayrıcalık yükseltme) |
| `name` | hayır | Varsayılan: açıklığın kimliği |
| `likelihood` | hayır | 0.01-1.0. Yazılmazsa adım türünün varsayılanı kullanılır |
| `mitre` | hayır | Varsayılan ATT&CK eşlemesini değiştirir (örneğin `"T1190"`) |
| `fix` | hayır | What-if sıralamasında gösterilecek düzeltme metni |
| `description` | hayır | Yolun "neden çalışır" satırında görünür |

- `rce` açıklıklar servislere bağlanır (`services[].vulns`) ve istismar edilince `runs_as` seviyesinde ayak basma noktası verir.
- `auth-bypass` açıklıklar servislere bağlanır; servis `remote_exec` ise ayak basma noktası, değilse servisin sunduğu varlıklara erişim verir.
- `privesc` açıklıklar hostlara bağlanır (`hosts[].local_vulns`) ve hostta `user` → `root` geçişi sağlar.

## Güvenlik duvarı: `rules` ve `policy`

```json
"rules": [
  { "id": "web-https", "from": "internet", "to": "web01", "port": 443, "proto": "tcp", "action": "allow", "note": "Public website" },
  { "id": "no-dmz-to-lan", "from": "dmz", "to": "lan", "action": "deny" },
  { "id": "mgmt-ssh", "from": "mgmt", "to": ["dmz", "data"], "port": [22, { "from": 8000, "to": 8080 }] }
],
"policy": { "default": "deny", "intra_zone": "allow" }
```

| Alan | Zorunlu | Açıklama |
|---|---|---|
| `id` | hayır | Kural kimliği; verilirse benzersiz olmalı. Raporlar adımın hangi kurala borçlu olduğunu gösterir |
| `from` | evet | Kaynak seçici(ler): bölge kimliği, host kimliği, `*` ya da bunların listesi |
| `to` | evet | Hedef seçici(ler); aynı biçim |
| `port` | hayır | Tek port, port listesi veya aralık. Yazılmazsa kural tüm portlara uyar |
| `proto` | hayır | Yazılmazsa hem TCP hem UDP'ye uyar |
| `action` | `allow` | `allow` veya `deny` |
| `note` | boş | Serbest açıklama; bulgularda gösterilir |

### Değerlendirme sırası

1. Kurallar **yazıldıkları sırayla** denenir. Kaynak, hedef, port ve protokolün hepsi uyan **ilk** kural karar verir.
2. Hiçbir kural uymuyorsa ve iki host **aynı bölgededeyse** `policy.intra_zone` uygulanır (varsayılan `allow`).
3. Aksi halde `policy.default` uygulanır (varsayılan `deny`).

Bir bölge içindeki trafiği de kurallara tabi tutmak isterseniz `intra_zone: "deny"` yazın ve izinleri açıkça verin.

### Port biçimleri

| Biçim | Anlamı |
|---|---|
| `443` | Tek port |
| `[80, 443]` | Port listesi |
| `{ "from": 8000, "to": 8080 }` | Aralık (dahil); `"min"` / `"max"` da kabul edilir |
| `[22, { "from": 8000, "to": 8080 }]` | Karışık liste |

## Varlıklar: `assets`

```json
{ "id": "customer-pii", "host": "db01", "port": 5432, "privilege": "user", "impact": 5, "label": "Customer PII database" }
```

| Alan | Varsayılan | Açıklama |
|---|---|---|
| `id` | - | Benzersiz kimlik |
| `host` | - | Varlığın bulunduğu host |
| `port` | hayır | Verilirse varlık bu servisin sunduğu veridir (veri tabanı, dosya paylaşımı, API) |
| `privilege` | bakın | Varlığı okumak için gereken ayrıcalık |
| `impact` | `3` | 1-5; risk skoruna girer |
| `label` | `id` | Raporda gösterilecek ad |
| `description` | boş | Serbest açıklama |

Erişim kuralları:

- **`port` verilmişse** varlığa iki türlü ulaşılır: (a) servise ağ üzerinden erişip onu *kullanmak* - kimlik doğrulaması yoksa, geçerli bir secret varsa, brute-force mümkünse veya bir `auth-bypass` açıklığı varsa; (b) aynı hostta, `privilege` ile belirtilen seviyede (yazılmamışsa servisin `runs_as` seviyesinde) ayak basmak.
- **`port` verilmemişse** varlık diskte durur: hostta `privilege` seviyesinde ayak basmak gerekir (yazılmamışsa `root`).

## Saldırganlar: `attackers`

```json
"attackers": [
  { "id": "external", "label": "External attacker", "zone": "internet" },
  { "id": "insider", "label": "Insider on the LAN", "zone": "lan" },
  { "id": "phished", "label": "Compromised workstation", "host": "ws01", "privilege": "user" }
]
```

| Alan | Açıklama |
|---|---|
| `id` | Benzersiz kimlik; `--attacker` seçeneği bunu kullanır |
| `label` | Raporlarda gösterilecek ad (varsayılan: `id`) |
| `zone` | Saldırganın **ağ konumu**. Bir hostu yok; kurallar bu bölgeden değerlendirilir ve `entry_vectors` bu saldırgan için geçerli olur |
| `host` | Saldırganın **ele geçirmiş olduğu** host. `privilege` ile birlikte başlangıç ayak basma noktası verir (varsayılan `user`) |

`zone` veya `host`'tan tam olarak biri verilmelidir. Yazılmazsa `internet` adında bir bölge varsa oraya, yoksa en düşük `trust` değerli bölgeye bir dış saldırgan yerleştirilir.

## Doğrulama kuralları

Model yüklenirken tüm sorunlar **toplanır** ve listelenir; araç ilk hatada durmaz. Denetlenenler:

- Zorunlu alanlar, türler, sayı aralıkları ve izin verilen değerler
- Kimlik benzersizliği: bölgeler + hostlar tek ad alanı; açıklıklar, varlıklar, saldırganlar, kural kimlikleri ve host içindeki secret'lar ayrı ad alanları
- Çapraz referanslar: hostun bölgesi, servisin açıklıkları, grant hedefleri (host var mı, port o hostta var mı), varlığın host ve portu, kural seçicileri, saldırganın bölgesi veya hostu
- Tür tutarlılığı: `privesc` açıklığı servise bağlanamaz, diğer türler `local_vulns`'a yazılamaz
- Aynı hostta aynı port + protokol yalnızca bir kez

Uyarı (hata değil): `remote_exec: true` olan bir serviste `auth` seçeneklerinin `none`/`anonymous` olması; bilinmeyen üst düzey alan.
