# Liste engelleme planı (2026-12-25)

Durum: plan. Henüz kod yok.

## 1. Hedef

Listeler sayfasındaki dört kategori (reklam, telemetri, zararlı yazılım, oltalama) isteğe bağlı olarak **engellenebilsin**.

- Her kategorinin kendi düğmesi olur. Hepsi **varsayılan olarak kapalıdır**; kapalıyken bugünkü gibi yalnızca işaretlenir.
- Karar IP'ye göre değil, **site adına göre** verilir. Aynı IP'yi paylaşan başka siteler etkilenmez.
- Güvenlik duvarından bağımsız çalışır. Sürücü ve bulut hesabı gerekmez.
- Tek tıkla kapanır. Dockport çökse, durdurulsa ya da kaldırılsa bile internet çalışmaya devam eder.

## 2. Yöntem seçimi

| Yöntem | Karar | Neden |
|---|---|---|
| IP engelleme (bugünkü domain kuralları gibi) | Hayır | Paylaşılan IP'lerde yanlış siteyi engeller, ilk bağlantıyı kaçırabilir |
| `hosts` dosyası | Hayır | 200 binden fazla satır; alt alan adlarını kapsamaz, sistem dosyası değişir |
| Ağ kartının DNS adresini değiştirmek | Hayır | Kullanıcının ayarını ezer, her ağ kartı için ayrı geri alma ister |
| Çekirdek sürücüsü | Hayır | İmza gereksinimi (bkz. `08-asama6-hazirlik.md`) |
| **Yerel DNS filtresi + tek bir Windows DNS ilke kuralı (NRPT)** | **Evet** | Ada göre karar verir, ağ kartı ayarlarına dokunmaz, tek kayıt silinince geri alınır |

### Nasıl çalışır

1. Dockport servisi `127.0.0.53:53` adresinde küçük bir DNS filtresi açar (UDP ve TCP, yalnızca bu bilgisayardan erişilir).
2. Tek bir NRPT kuralı (`.`) Windows'un DNS istemcisine "adları buraya sor" der.
3. Filtre adı listelerde arar:
   - **Listede ve kategorisi açık:** `0.0.0.0` / `::` döner, bağlantı kurulmaz.
   - **Listede değil:** soru, ağın mevcut DNS sunucusuna olduğu gibi iletilir. Yeni bir DNS sağlayıcısı eklenmez.
4. Yanıttaki CNAME adları da denetlenir; başka ad arkasına saklanan izleyiciler yakalanır.

### Bu bilgisayarda ölçülenler

- Port 53'ü `0.0.0.0` üzerinde `svchost` kullanıyor (Internet Bağlantısı Paylaşımı ve Hyper-V ağı açık). Buna rağmen `127.0.0.53:53` UDP ve TCP olarak açılabildi, UDP paketi doğru yere ulaştı.
- NRPT kuralı yok. Chrome, Edge ve Firefox için makine düzeyinde ilke de yok.
- Portmaster çalışıyor ve DNS sorgularını kendine yönlendiriyor. **Dockport filtresinin denemesi Portmaster kapalıyken yapılmalı**; ikisi birlikteyken hangisinin engellediği ayırt edilemez.

## 3. İnternetin kesilmemesi

En büyük risk: filtre durur, NRPT kuralı kalırsa hiçbir ad çözülmez. Önlemler:

1. **Sıra:** Kural, filtre gerçek bir sorguyu başarıyla yanıtlamadan eklenmez. Kapanırken önce kural silinir, sonra filtre durur.
2. **Bekçi süreç:** Servis, kendisini izleyen küçük bir süreç başlatır. Servis beklenmedik biçimde ölürse kuralı siler ve DNS önbelleğini temizler.
3. **Yeniden başlatma:** Kural geçici (volatile) kayıt anahtarı olarak yazılır; bilgisayar kapanınca kendiliğinden yok olması beklenir. Prototipte doğrulanacak.
4. **Sağlık denetimi:** Filtre art arda yanıt veremezse kural kaldırılır ve arayüz "engelleme durdu" der. Yalnızca internetin kesik olması bunu tetiklemez.
5. **Servis açılışı:** Önceki çalışmadan kalan Dockport kuralı önce temizlenir.
6. **Kaldırma ve güncelleme:** MSI, servisi durdururken kuralı da siler.
7. **Elle kurtarma:** `dockport.exe dns-reset` komutu README'de yazılı olur.

Yalnızca Dockport'un kendi kimliğini taşıyan kural silinir; VPN veya şirket kurallarına dokunulmaz. Makinede grup ilkesiyle gelen NRPT kuralı varsa yerel kural yok sayılabilir; bu durumda özellik açılmaz ve nedeni gösterilir.

## 4. Arayüz

**Listeler sayfası**
- Kategori başına "Engelle" düğmesi ve üstte tek cümlelik durum.
- **İzin verilen siteler:** listeye takılan bir siteyi istisna yapma ve geri alma.
- **Bugün engellenenler:** site, kategori, uygulama, sayı ve yanında "İzin ver".
- **10 dakika duraklat:** bir site bozulduğunda hızlı deneme.

**Genel Bakış:** engelleme açıksa "Yalnızca izleme" yerine gerçek durum yazar.

**Ağ etkinliği:** listeyle engellenen sorgular, nedeniyle birlikte görünür.

## 5. Sınırlar (arayüzde ve README'de yazılacak)

- **YouTube gibi, reklamı içerikle aynı adresten sunan siteler:** DNS ile engellenemez.
- **Tarayıcının kendi "Güvenli DNS"i:** elle bir sağlayıcı seçilmişse filtre atlanır. Firefox'un varsayılan ayarı için Mozilla'nın tanımladığı `use-application-dns.net` işareti kullanılır; kullanıcının kendi seçimi değiştirilmez.
- **Kendi DNS'ini kullanan programlar** ve doğrudan IP'ye bağlanan zararlılar kapsam dışıdır.
- **VPN:** kendi DNS kuralını koyan VPN'lerde filtre devre dışı kalabilir.
- **Uygulama başına istisna yok:** bütün sorular filtreye Windows'un DNS istemcisinden gelir. İstisnalar site bazındadır.
- **Kapsam Portmaster'dan dar olur:** o birçok listeyi birlikte kullanıyor, Dockport'ta kategori başına bir liste var. İlk sürümden sonra farkı ölçüp liste eklemeye karar veririz.

## 6. Aşamalar

### Aşama A — Prototip (kurulu programa dokunmadan)
Geçici bir komut; kural en fazla birkaç dakika kalır ve bağımsız bir bekçi siler. Yanıtlanacak sorular:
1. Windows, `.` kuralıyla `127.0.0.53` adresini gerçekten kullanıyor mu?
2. Chrome ve Edge bu kurala uyuyor mu? Chromium kaynağı NRPT kuralını algılıyor, ama davranışa etkisini belgeyle doğrulayamadım.
3. Geçici kayıt anahtarı çalışıyor mu, kural silinince ağ hemen eski hâline dönüyor mu?
4. Dockport, sorguyu yapan uygulamayı ETW'den görmeye devam ediyor mu?
5. Hyper-V, yerel ağ adları ve modem arayüzü etkileniyor mu?

**1, 2 veya 3 başarısızsa durulur**, yöntem yeniden değerlendirilir.

### Aşama B — Filtre
`src/internal/dnsfilter`: UDP/TCP dinleme, iletme, önbelleksiz çalışma (Windows zaten önbellekliyor), CNAME denetimi, ağ değişince üst sunucuyu yenileme. `golang.org/x/net/dns/dnsmessage` yeterli; yeni bağımlılık yok.

### Aşama C — Güvenlik ve geri alma
3. bölümdeki önlemlerin tamamı. Servis zorla öldürülerek, durdurularak ve yeniden başlatılarak denenir.

### Aşama D — Arayüz ve kayıt
4. bölüm, API uçları (yazma uçları mevcut belirteçle korunur), geçmişe "liste engelledi" bilgisi.

### Aşama E — Doğrulama ve sürüm 0.10.0
README, CHANGELOG, doğrulama belgesi, MSI.

## 7. Kabul ölçütleri

| Konu | Ölçüt |
|---|---|
| Doğru engelleme | `alb.reddit.com` engellenirken `www.reddit.com` ilk denemede açılır |
| Paylaşılan IP | Aynı IP'deki izinli siteler etkilenmez |
| Kurtarma | Servis zorla öldürülünce ad çözümleme 5 saniye içinde düzelir |
| Kapatma | Düğme kapanınca NRPT kuralı kalmaz, ağ kartı DNS ayarları öncekiyle aynıdır |
| Hız | Filtrenin eklediği ortanca gecikme 2 ms'nin altında |
| Kaynak | Ek bellek 10 MB'ın altında, boşta CPU ölçülemeyecek kadar düşük |
| Gerçek kullanım | Chrome ve Edge ile günlük siteler; giriş, video ve indirme çalışır |

## 8. Kaynaklar

- [DnsClientNrptRule — `.` bütün adlarla eşleşir](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/ramgmtpsprov/dnsclientnrptrule)
- [Microsoft: Name Resolution Policy Table](https://learn.microsoft.com/en-us/windows-server/networking/dns/name-resolution-policy-table)
- [Grup ilkesi varsa yerel NRPT kurallarının yok sayılması (Island)](https://www.island.io/blog/man-7-windows-nrpt)
- [Chromium `dns_config_service_win.cc` — NRPT algılama](https://sources.debian.org/src/chromium/139.0.7258.127-1/net/dns/dns_config_service_win.cc)
- [Mozilla: `use-application-dns.net`](https://support.mozilla.org/en-US/kb/canary-domain-use-application-dnsnet)
