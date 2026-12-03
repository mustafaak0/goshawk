# Ağ Saldırı Yolları Rehberi

Bu rehber üç soruyu cevaplar:

1. Gerçek bir ağı Goshawk modeline **nasıl dökersiniz**?
2. Aracın tanıdığı her saldırı adımı **gerçekte ne anlama gelir**, ortamınızda nasıl görünür, nasıl önlenir?
3. Çıkan yolları bir **mor takım egzersizine** nasıl çevirirsiniz?

Alan sözlüğü için [`model-format.md`](model-format.md) dosyasına bakın.

## Saldırı yolu nedir?

```
 external attacker ──exploit──▶ web01 (user) ──stolen credential──▶ customer-pii
   giriş noktası        0.90    ayak basma           0.85             varlık
                                noktası
```

- **Giriş noktası** (`attacker`): saldırganın başladığı yer. Bir ağ konumu ("internet'ten") ya da ele geçirilmiş bir host.
- **Ayak basma noktası** (`foothold`): saldırganın kod çalıştırabildiği bir host, `user` veya `root` ayrıcalığıyla.
- **Adım**: iki düğüm arasındaki bir kenar. Her adım iki şartı birlikte sağlar: trafik güvenlik duvarından geçiyor *ve* servis bir şekilde kullanılabiliyor.
- **Varlık** (`asset`): korunması gereken şey. Yolun bitiş noktası.
- **Yol**: girişten varlığa bir adım dizisi. Başarı olasılığı adım olasılıklarının çarpımıdır.

Goshawk'ın temel varsayımı saldırganın **hiçbir şey kaybetmemesidir**: ele geçirdiği her host ve kimlik bilgisi yanında kalır. Bu yüzden aynı düğümlere uğrayıp fazladan bir düğüm ekleyen dolambaçlı yollar ayıklanır; her liste gerçekten farklı bir güzergah gösterir.

## Modeli kurmak

Küçük başlayın ve modeli gerçeklikle karşılaştırarak büyütün. Beş adım:

### 1. Bölgeleri çizin

Aynı güven seviyesini paylaşan hostları bir bölgeye koyun. Tipik bir kurumsal ağ için `internet` (trust 0), `dmz` (1), `lan` (2), `data` (3), `mgmt` (3) iyi bir başlangıçtır.

Sorulacak soru: *"Bu iki host arasındaki trafiği kim engelliyor?"* Cevap "hiçbir şey" ise ya aynı bölgededirler ya da aralarında unutulmuş bir kural vardır - ikisi de modelde görünmeli.

### 2. Hostları ve servisleri listeleyin

Envanterden, tarama sonuçlarından veya CMDB'den başlayın. Her host için **saldırı yüzeyi oluşturan** servisleri yazın: dışarıdan veya başka bir bölgeden erişilebilen her port, kimlik doğrulaması olan her servis. Bir hostun 445 ve 22'si modelde yoksa Goshawk o hostu "kapı yok" sayar - bu sessiz bir yanılgıdır, o yüzden `goshawk check` çıktısındaki `auth-unspecified` bulgularını bir yapılacaklar listesi olarak görün.

### 3. Kimlik doğrulamasını dürüstçe yazın

Modelin en öznel kısmı budur ve sonucu en çok etkileyen kısım da.

| Soru | Alan |
|---|---|
| Servis kimlik doğrulaması istiyor mu? | `auth.method` |
| Parola denemelerinde hesap kilitleniyor mu? | `auth.lockout` |
| MFA var mı? | `auth.mfa` |
| Varsayılan hesap değiştirildi mi? | `default_creds` |
| Bu servise girmek kod çalıştırmayı sağlıyor mu? | `remote_exec` |
| Kimlikle giriş hangi ayrıcalık verir? | `exec_as` |
| Açıklık istismar edilince hangi ayrıcalık kazanılır? | `runs_as` |

İki tuzak:

- **`lockout`'u yazmamak brute-force'u kapatmaz, bilinmez yapar.** Araç kırılabilir servisi varsaymak yerine sessizce yoksayar. Kilitlenme politikanızı bilmiyorsanız `guessable-passwords` bulgusu alamazsınız; öğrenin ve yazın.
- **`exec_as` çoğu Windows servisinde `root`'tur.** SMB'ye normal bir kullanıcı hesabıyla girmek paylaşımları açar ama kod çalıştırmaz. `exec_as: "root"` yazmazsanız araç her phish'lenmiş kullanıcıya alan denetleyicisinde kabuk verir.

### 4. Kuralları sırayla yazın

Güvenlik duvarından kural setini dışa aktarın ve **sırayı koruyarak** modele taşıyın. Goshawk ilk eşleşmenin kazandığı gerçek bir değerlendirme yapar; sırayı bozarsanız gölgede kalan kurallar yanlışlıkla etkin görünür.

Geniş NAT, VPN ve bulut güvenlik grubu kurallarını basitleştirin: Goshawk'ın sorusu "A, B'nin o portuna bağlanabilir mi?" - yol üzerindeki cihazların ayrıntısı gerekmez.

### 5. Kimlik bilgilerini ve varlıkları ekleyin

**Kimlik bilgileri** yolları birbirine bağlayan yapı taşıdır. Aranacak yerler:

- Uygulama yapılandırma dosyaları (veri tabanı bağlantı dizeleri, API anahtarları)
- CI/CD değişkenleri, dağıtım anahtarları, scheduled task tanımları
- Windows'ta önbellekteki hash'ler (aynı bilgisayarda oturum açmış her hesap), yerel yönetici parolaları (LAPS yoksa hepsi aynı olabilir)
- Servis hesapları: hangi hesap hangi serviste çalışıyor, nereye bağlanıyor?

Her secret için iki şey karar verin: **hangi ayrıcalıkla okunabilir** (`privilege`) ve **nerede geçerli** (`grants`). Bir yapılandırma dosyasındaki parola `user`'dır: servisi ele geçiren herkes okur.

**Varlıklar** işin sahibiyle konuşularak belirlenir: "Kaçarsa başınız ağrır?" Veri tabanları, yedekler, AD veri tabanı, kaynak kodu, sır oluşturan anahtarlar. `impact` değerini iş etkisine göre verin (5 = yasal bildirim / iş durması).

### 6. Saldırganları tanımlayın

En az iki tane düşünün:

- `{"id": "external", "zone": "internet"}` - dış saldırgan.
- `{"id": "insider", "zone": "lan"}` - LAN'da konumlanmış içeriden gelen tehdit; yanal hareket için gördüğü yüzey çok daha büyüktür.
- Gerekirse `{"id": "phished", "host": "ws01", "privilege": "user"}` - "bu host zaten düştü varsayalım" senaryosu.

### Doğrulama

Model hazır olunca `goshawk surface MODEL` çıktısını gerçeklikle karşılaştırın: her hostun "reachable from" satırı, o bölgeden bir hostta `Test-NetConnection` veya `nc` ile yaptığınız denemelerle uyuşuyor mu? Uyuşmuyorsa model yanlıştır, araç değil.

## Adım türleri

`goshawk techniques` güncel listeyi ve varsayılan olasılıkları verir.

| Adım | ATT&CK | Varsayılan olasılık | Modelde nasıl doğar |
|---|---|---|---|
| `exploit` | T1190 (dış) / T1210 (iç) | 0.80 | Serviste `type: "rce"` açıklık |
| `auth-bypass` | T1210 | 0.80 | Serviste `type: "auth-bypass"` açıklık |
| `no-auth` | - (CWE-306) | 0.95 | `auth.method: none` |
| `default-credentials` | T1078.001 | 0.90 | `default_creds: true` |
| `stolen-credential` | T1078 (+ T1550.002, T1021.00x) | 0.85 | Ayak basılan hostta geçerli bir `secret` |
| `brute-force` | T1110.001 | 0.50 | `password` + `lockout: false` + `mfa: false` |
| `phishing` | T1566.001 | 0.30 | Hostta `entry_vectors` |
| `spearphishing-link` | T1566.002 | 0.25 | Hostta `entry_vectors` |
| `drive-by` | T1189 | 0.20 | Hostta `entry_vectors` |
| `privesc` | T1068 | 0.70 | Hostta `local_vulns` |
| `local-access` | T1005 | 1.00 | Varlık ile aynı hostta yeterli ayrıcalık |

### İstismar (`exploit`) - T1190 / T1210

**Ne:** Dinleyen bir servisteki açıklık, servisin hesabı adına kod çalıştırır. İnternete açık bir uygulamada (T1190) genelde ilk adımdır; içeride (T1210) yanal hareketin motorudur.

**Ortamda nasıl görünür:** Web sunucusu sürecinin beklenmeyen bir alt süreç başlatması (`java` → `sh`/`powershell`), crash-restart döngüleri, WAF loglarında bilinen payload imzaları, uygulamadan dışarı doğru DNS/HTTP çağrıları (OOB doğrulama), Windows'ta Print Spooler'ın (`spoolsv.exe`) beklenmeyen dosyalar yazması veya alt süreç başlatması.

**Önlem:** Hızlı yama, servis hesabının ayrıcalığını düşürmek (`runs_as`), saldırı yüzeyini küçültmek, ağ seviyesinde servisler arası port kısıtlaması. İçeride T1210, yalnızca "ihtiyaç duyulan host → ihtiyaç duyulan port" kuralıyla engellenir; düz bir LAN'de her host herkesi istismar edebilir.

### Kimlik doğrulamayı atlatma (`auth-bypass`) - T1210

**Ne:** Bir hata, kimlik bilgisi sunmadan servisi kullanmayı sağlar (örneğin bir yönetim panelinde kimlik doğrulamasını atlayan bir CVE).

**Önlem:** Yama. `remote_exec`'li bir serviste bu adım doğrudan kabuk verir; öyle bir servisi güvenilmeyen bir bölgeye açmayın.

### Kimliksiz servis (`no-auth`) - CWE-306

**Ne:** Servis hiç kimlik doğrulaması istemiyor. Kimlik doğrulaması *yapılandırılmayı unutulmuş* Elasticsearch, Redis, rsync modülü, Docker API, S3 kovası.

**Önlem:** Kimlik doğrulaması açın ve erişimi ağ seviyesinde kısıtlayın. `asset-without-auth` bulgusu kritik seviyededir çünkü bu adımın olasılığı 0.95'tir: hiçbir şans faktörü yoktur.

### Varsayılan hesaplar (`default-credentials`) - T1078.001

**Ne:** `admin/admin`, `root/root`, `public` community string'i hiç değiştirilmemiş.

**Önlem:** Sağlama sırasında varsayılan hesapları kapatın, düzenli tarama yapın.

### Çalınmış kimlik bilgisi (`stolen-credential`) - T1078

**Ne:** Ele geçirilen hostta bulunan parola, anahtar, hash veya token başka bir serviste tekrar oynatılır. Saldırgan meşru bir hesapla giriş yaptığı için çoğu kural alarm vermez.

ATT&CK eşlemesi servise göre incelir: SMB'de hash → Pass the Hash (T1550.002); SSH anahtarı → T1021.004; RDP → T1021.001; WinRM → T1021.006.

**Ortamda nasıl görünür:** Bir servis hesabının *normalde bağlanmadığı* kaynaktan giriş yapması (veri tabanına web sunucusu dışından bağlantı, yönetici hesabıyla iş istasyonundan etki alanı denetleyicisine ağ oturumu). Windows'ta 4624/Logon Type 3 + NTLM + ayrıcalıklı hesap + yönetim dışı iş istasyonu kombinasyonu, 4648 (açık kimlik bilgisiyle oturum), `sshd` loglarında beklenmeyen kaynaktan anahtarla giriş.

**Önlem:** Kimlik bilgilerini dosyalardan çıkarın (yönetilen kimlik, kısa ömürlü token), her secret'ı **tek bir hedefe** kapsamleyin (`grants`), ayrıcalıklı hesapların iş istasyonlarında önbelleğe alınmasını engelleyin (ayrıcalıklı erişim iş istasyonu), yönetim protokollerine yalnızca sıçrama hostundan erişim.

### Parola tahmini (`brute-force`) - T1110.001

**Ne:** Çevrimiçi parola denemeleri. Aracın varsayımı: kilitlenme ve MFA yoksa olasılık 0.5, herhangi biri varsa yol doğmaz.

**Ortamda nasıl görünür:** 4625 patlamaları, 4740 (hesap kilitlendi), `sshd` "Failed password" serileri, tek kaynaktan çok hesaba denemeler (parola spreyi - T1110.003).

**Önlem:** Hesap kilitleme, MFA, hız sınırı, dışarıdan SSH/RDP'yi VPN veya sıçrama hostunun arkasına almak.

### Phishing ve tarayıcı yolları (`phishing`, `spearphishing-link`, `drive-by`) - T1566.001 / T1566.002 / T1189

**Ne:** Kullanıcı hiledir. Ekli dosya, bağlantı veya ziyaret edilen sayfa iş istasyonunda kod çalıştırır. Bunlar bir servisi değil bir *insanı* hedef aldığı için ağ kurallarına tabi değildir; `entry_vectors` yazdığınız her host için doğar.

**Ortamda nasıl görünür:** Office uygulamasından `cmd`/`powershell` doğan süreç zincirleri, makro uyarıları, e-posta ağ geçidinde yeniden yazılan bağlantılar, tarayıcıdan beklenmeyen alt süreç.

**Önlem:** E-posta filtreleme, makro engelleme, tarayıcı yaması, EDR, kullanıcı farkındalığı. *En etkilisi:* yönetici hesaplarının e-posta okuyan makinede hiç oturum açmaması - bakınız `entry-vector-exposure` bulgusu.

### Ayrıcalık yükseltme (`privesc`) - T1068 / T1548

**Ne:** Aynı hostta `user` → `root`. NOPASSWD sudo kuralı, setuid binary, UAC atlatma, yamasız yerel açıklık.

**Ortamda nasıl görünür:** `sudo` loglarında beklenmeyen komutlar, 4672/4720 (ayrıcalıklı oturum, hesap oluşturma), bilinen UAC atlatma araçlarının bıraktığı kayıt defteri değişiklikleri.

**Önlem:** `sudo` kurallarını gözden geçirmek, UAC'yi en yüksek seviyeye almak, kullanıcılara yerel yönetici hakkı vermemek.

### Yerel okuma (`local-access`) - T1005

**Ne:** Doğru ayrıcalıkla hosttaysanız varlık disktedir. Olasılık 1.0'dır: bir saldırı değil, saldırının *getirisidir*. AD veri tabanı için saldırgan `ntds.dit` dosyasını kilitteyken kopyalayamaz; `ntdsutil`, `esentutl /vss` veya disk gölge kopyası kullanır - bu araçların bir etki alanı denetleyicisinde görünmesi güçlü bir saldırı göstergesidir.

**Önlem:** Veriyi hostun erişemediği anahtarla şifrelemek, toplu dosya erişimine alarm koymak.

## Risk skorunu okumak

```
olasılık = adım olasılıklarının çarpımı        risk = 100 × olasılık × etki / 5
```

| Seviye | Aralık | Kabaca anlamı |
|---|---|---|
| critical | 60-100 | Tek adımlı veya iki adımlı, neredeyse kesin yol |
| high | 35-59 | Kısa yol, bir şanslı adım |
| medium | 12-34 | Phishing gibi belirsiz bir adım içeren yol |
| low | 1-11 | Uzun, çok adımlı zincir |

Olasılıklar **ölçüm değil, modelleme varsayımıdır**. Amaç yolları birbiriyle karşılaştırılabilir kılmaktır. Kendi tehdit modeliniz farklıysa açıklık başına `likelihood` yazın; araç yeniden hesaplar.

## What-if sonuçlarını okumak

`goshawk fix` her düzeltmeyi **tek başına** uygular ve kalan en kötü riski ölçür. İki durum dikkat ister:

1. **Risk düşmüyor ama adımlar siliniyor.** Örnek modelde PrintNightmare'i yamalamak 8 adım siler ama riski 26'da bırakır: yönetici iş istasyonundaki domain admin hash'i aynı kapıyı açar. Bu, yamanın gereksiz olduğu anlamına gelmez; *tek başına yetmediği* anlamına gelir. İkinci yolu da kapatan düzeltmeyi (hash'i oradan kaldırmak) birlikte uygulayın.

2. **Yol kayıyor.** Web sunucusunu internete kapatmak riski 77'den 38'e düşürür, sıfıra değil: saldırgan SSH'i brute-force edilmiş komşu sunucudan DMZ içinden aynı açıklığa ulaşır. "Risk after the fix" sütunu kalan yolun kaynağını gösterir; `--format json` ile kalan yolun adımlarını da görebilirsiniz.

## Mor takım egzersizi: modelden teste

En iyi yollar listesi, doğrulanacak hipotezlerin listesidir. Her adım için "bu iddiayı *güvenli biçimde* nasıl kanıtlar veya çürütürüm?" sorusunu sorun:

| Adım türü | Güvenli doğrulama |
|---|---|
| `exploit` | Açıklık taramasıyla varlığı doğrulama; istismar *denenmez*, yama durumu kontrol edilir |
| `stolen-credential` | İlgili dosyayı / görev tanımını okuyup kimlik bilgisinin gerçekten orada olduğunu ve hedefte geçerli olduğunu kontrol etme |
| `brute-force` | Kilitleme ve MFA politikasını okuma (AD Group Policy, `sshd_config`, uygulama ayarı) |
| `no-auth` | Laboratuvar hostundan servise bağlanıp kimlik doğrulaması istenip istenmediğini görme |
| `exploit` için `segment` düzeltmesi | İzin verilen kaynak *dışında* bir hosttan porta bağlanma denemesi (beklenen: reddedildi) |
| `phishing` | Kimlik avı simülasyonu ile o hostun kullanıcılarının hedeflenebilirliğini ölçme |

Sonra her adım için **tespit edilip edilmediğini** test edin: mor takım adımı güvenli biçimde taklit eder (örneğin servis hesabıyla beklenmeyen kaynaktan bir giriş yapar), mavi takım alarmın düştüğünü doğrular. Modelde kalan yol sayısı değil, *alarm veren yol sayısı* olgunluk ölçütünüzdür.

Modeli deponuzda tutun ve `goshawk report model.json --fail-on high` ile CI'da çalıştırın: yeni bir kural veya servis kritik bir yol açarsa build kırılır.

## Sık yapılan modelleme hataları

| Hata | Sonucu | Çözüm |
|---|---|---|
| Bölge içi trafik göz ardı ediliyor | Düz bir LAN'de her host diğerlerine ulaşır; yanal hareket yolları sürpriz gelir | Varsayılan `intra_zone: allow`'un farkında olun, `flat-segment` bulgusunu okuyun; mikro-segmentasyon uyguladıysanız `intra_zone: "deny"` yazıp izinleri açıkça verin |
| `exec_as` unutuluyor | Windows iş istasyonuna phish'lenen her kullanıcı etki alanı denetleyicisinde kabuk alır | SMB için `exec_as: "root"` |
| `lockout` yazılmıyor | Brute-force yolları sessizce yok sayılır | Politikayı öğrenin, yazın |
| Secret `privilege`'ı `root` yazılıyor ama dosya herkese açık | Pivot yolları kaçar | Yapılandırma dosyaları `user`'dır |
| `port`'suz varlık | Herkes `root` olmak zorunda | Veri tabanı gibi servislerin sunduğu varlıklara `port` verin |
| Yalnızca dış saldırgan modelleniyor | Insider'ın yanal hareket yüzeyi görünmez | `{"zone": "lan"}` saldırganı ekleyin |
| Kurallar sırasız giriliyor | Gölgede kalan kurallar etkin görünür | Güvenlik duvarı sırasını koruyun |
| SYSTEM hesabıyla çalışan servis `runs_as: "user"` bırakılıyor | İstismar kullanıcı ayrıcalığı sanılır, risk düşük görünür | Servis hesabını doğru yazın |

## Kaynaklar

- [MITRE ATT&CK](https://attack.mitre.org/) - teknik kimlikleri ve taktikler
- [MITRE D3FEND](https://d3fend.mitre.org/) - savunma teknikleri için karşılık gelen bilgi tabanı
- OWASP [Attack Surface Analysis](https://owasp.org/www-community/Attack_Surface_Analysis_Cheat_Sheet)
- BloodHound (SpecterOps) - Active Directory ilişkileri için tamamlayıcı araç; Goshawk AD içindeki grup ve hak ilişkilerini modellemez
