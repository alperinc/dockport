# Aşama 6 — sürücüsüz Sor modu ve bildirimler (2026-12-22, v0.6.1)

Karar: imzalı sürücü yerine sürücüsüz "Sor modu" (gerekçe: `08-asama6-hazirlik.md`).

## Nasıl çalışır

- **Engelleme ve izinler:** Sor modu açıkken Dockport'un dinamik WFP alt katmanında düşük ağırlıklı bir engelleme filtresi bulunur. Bu filtre, kuralı olmayan programların **giden internet** bağlantılarını durdurur.
  - Şunlar her zaman geçer:
    - Yerel ağ ve döngü adresi (127.0.0.1).
    - Windows servis süreçleri (svchost vb.) ve Dockport'un kendisi.
    - "İzin ver" kuralı olan programlar.
  - Filtre ağırlıkları:

    | Filtre | Ağırlık |
    |---|---|
    | Sor engeli | 1 |
    | Yerel ağ izni | 4 |
    | İzin kuralı / sistem | 6 |
    | Uygulama engeli | 10 |
    | IP/domain engeli | 14 |

    Açık engelleme kuralları her zaman kazanır.
- **İstekler:** Windows engellenen her denemeyi bir WFP ağ olayı (classify-drop) olarak yayınlar. Dockport bu olaylara `FwpmNetEventSubscribe0` ile abone olur ve yalnızca kendi Sor filtresinin yol açtığı olayları alır. Bu olaylardan "izin bekleyen uygulama" listesi oluşur: program, son hedef, deneme sayısı.
  - Windows'un olay toplama ayarı zaten açık olduğu için Dockport bu sistem ayarını değiştirmez, yalnızca okur.
- **Açılırken otomatik izin:** Sor modu açılırken, o an çevrimiçi olan ve son 7 günde internete çıkan programlara aynı adımda "izin ver" kuralı eklenir. Bu değişiklik geri alınırsa mod kapanır ve bu kurallar da silinir.
- **Windows bileşenleri (kapatılabilir ayar):** Windows klasörü ve Microsoft Defender altındaki programlar sorulmadan otomatik izin kuralı alır. Bu kurallar değişiklik günlüğüne yazılır.
- **Bildirimler:** Servis oturum 0'da çalıştığı için masaüstüne bildirim gösteremez. Bildirim olaylarını bellekte tutar ve `GET /api/v1/notifications` ile sunar. `dockport-ui -tray` (tepsi simgesi) bu ucu 3 saniyede bir yoklar ve Windows bildirimi gösterir.
  - Bildirim türleri: yeni izin isteği ve zararlı yazılım/oltalama listesindeki bir domainin sorgulanması (aynı domain için 6 saatte bir).
  - Bildirime tıklamak ilgili sayfayı açar.
  - Tepsi oturum açılışında başlar (HKLM Run). Yükseltme ve kaldırmada MSI tarafından kapatılır (`util:CloseApplication`). Bellek kullanımı yaklaşık 13 MB.
- **Arayüz:** Güvenlik duvarı sayfasında Sor modu kartı var: aç/kapat, otomatik izin ayarı ve bekleyen istekler için "İzin ver / Engelle / Yoksay" düğmeleri. Menüde bekleyen istek sayısı rozet olarak görünür.
- **Komut satırı:** `dockport fw ask [on|off]`, `dockport fw allow-app <exe>`.

## Sınırlar

- **İlk deneme düşer.** Kullanıcı modu WFP bağlantıyı bekletemez. İzin verildikten sonra programın bir sonraki denemesi bağlanır.
- **Yalnızca giden bağlantılar.** Gelen bağlantılar Sor modunun kapsamı dışındadır (Windows Güvenlik Duvarı'nın görevi).
- **Programı olmayan çekirdek bağlantıları** (System süreci) istek olarak gösterilemez, yalnızca sayılır.
- **svchost içindeki servisler** ayrı ayrı ayırt edilmez; svchost her zaman geçer.

## Doğrulama (bu bilgisayar, gerçek bağlantılar)

| Test | Sonuç |
|---|---|
| Ağ olayı aboneliği (yönetici testi) | Engellenen curl kopyasının olayı doğru yol, 192.168.1.103 → 140.82.121.4:443/TCP ve filtre kimliğiyle geldi |
| Uçtan uca birim testi (`TestAskModeEndToEnd`, ayrı WFP oturumu, gerçek github.com) | 6 adımın hepsi geçti: izin kuralı engellemiyor; Sor modunda bilinmeyen program durduruluyor ve istek oluşuyor; izin verilince bağlanıyor; engelleme kuralı kazanıyor; mod kapanınca serbest; geri alma zinciri her şeyi temizliyor |
| Kurulu servis (0.6.1) | Güvenlik duvarı açıkken 33 izin kuralı = 66 izin filtresi; izinli curl 200. Sor modunda yeni program durduruldu, istek ve bildirim oluştu ("curl-yeni.exe internete bağlanmak istiyor — Hedef 140.82.121.3:443 (GitHub, Inc.)"); `allow-app` sonrası 200 |
| Arayüz | Menü rozeti "1"; istek satırı ve düğmeler göründü; konsol hatası yok |
| MSI | 0.5.0 → 0.6.0 → 0.6.1 yükseltmeleri 0; Run anahtarı yazıldı; yükseltmede tepsi kapatıldı |
| Bellek | Servis 38 MB, tepsi 13 MB |

### Testte bulunan ciddi hata (0.6.0, düzeltildi)

- **Hata:** "İzin ver" kuralını WFP filtresine çeviren kod parçası dosyaya eklenmemişti. Kod düzenlemesi sessizce eşleşmemişti.
- **Sonuç:** "İzin ver" kuralları **engelleme** olarak kuruldu. Sor modu açılırken eklenen 33 kural Chrome, curl ve diğer programların internetini kesti. Kullanıcı güvenlik duvarını kapatarak durdurdu.
- **Düzeltmeler:**
  - İzin kuralı artık yalnızca izin filtresi kuruyor.
  - Bilinmeyen bir eylem asla engellemeye dönüşmüyor; hata verir.
  - Hatayı yakalayan uçtan uca test eklendi.
- **Test sırasındaki ek aksaklık:** Testin ilk sürümü izin listesi vermeden Sor modunu açtığı için gerçek programları yaklaşık 2 saniye durdurdu. Test artık önce çalışan tüm programlara izin veriyor.

## Portmaster ile karşılaştırma (Portmaster v2 arayüzü, yalnızca incelendi)

| Portmaster | Dockport |
|---|---|
| Default Network Action: Allow / Block / Prompt | Sor modu (Prompt karşılığı); varsayılan İzin ver |
| Prompt Desktop Notifications, Prompt Timeout (60 sn) | Tepsi bildirimleri; istekler zaman aşımına uğramaz, listede kalır |
| Bağlantıyı bekletir (çekirdek sürücüsü) | İlk deneme düşer (sürücüsüz) |
| Filtre listeleri (reklam, zararlı yazılım, aldatma, NSFW…) ile engelleme | Listelerle işaretleme (kullanıcı kararı), tek tıkla domain kuralı |
| Bağlantı başına karar nedeni ("Default Network Action", "Block Secure DNS…") | 0.7.0: canlı bağlantılarda "Karar" sütunu, engellenen denemelerde kural numarası ve nedeni |
| Bağlantı grafiği, sağlayıcı/ülke/domain/uygulama süzgeçleri | 0.7.0: genel bakışta son 10 dakikanın yeni/engellenen bağlantı grafiği; süzgeç ve arama |
| svchost servislerini ayrı gösterme ("Windows Service: BITS") | 0.7.0: "svchost.exe · Dnscache" gibi servis adıyla gösterim, geçmişte aranabilir |

## 0.7.0 — karar nedeni, engellenenler, bağlantı grafiği, svchost servisleri

**Nasıl çalışır**

- **svchost servisleri:** Servis denetim yöneticisinden (`EnumServicesStatusEx`, `SC_ENUM_PROCESS_INFO`) hangi PID'de hangi servislerin çalıştığı okunur (en fazla 2 sn'de bir, yalnızca svchost için). Ad, bağlantıya `process.service` olarak eklenir. Geçmiş veritabanına `app_service` sütunu eklendi (otomatik geçiş; eski kayıtlarda boş). Uygulamalar sayfası svchost'u servis başına ayrı satırda gösterir.
- **Engellenen denemeler:** Güvenlik duvarı açıkken WFP classify-drop olaylarına abone olunur (yalnızca sor modu açıkken değil). Her Dockport engelleme filtresinin kimliği, onu oluşturan kurala (veya sor moduna) eşlenir. Başka ürünlerin (Windows Güvenlik Duvarı, Portmaster) filtreleri yok sayılır. Son 1000 deneme bellekte tutulur ve 10 sn içindeki tekrarlar sayaçta birleştirilir. Kayıt diske yazılmaz. API: `GET /api/v1/firewall/blocked?since=1h`.
- **Karar nedeni:** Canlı bağlantılar için mevcut kurallarla hangi kuralın karar verdiği hesaplanır ve WFP ağırlık sırası izlenir: IP/domain engeli → uygulama kuralı → sor modu → "Kural yok: varsayılan izin". Bu, kuralların şu anki sonucudur; bağlantı kurulduğu anda verilen karar kaydedilmez (sürücü olmadan izin verilen bağlantılar için olay gelmez).
- **Grafik:** `GET /api/v1/activity?minutes=10`, 10 sn'lik kovalarda yeni bağlantı (geçmiş veritabanı ve henüz yazılmamış canlı akışlar, yerel döngü hariç) ve engellenen deneme sayısı döner. Genel bakışta dış kütüphane kullanmayan bir SVG ile çizilir ve fareyle üzerine gelince kova ayrıntısı görünür. Renkler (#0d9488 / #dc2626, koyu temada #ef4444) renk körlüğü ayrımı için doğrulayıcıdan geçti.

**Doğrulama (bu bilgisayar, 0.7.0 kurulu servis)**

| Deneme | Sonuç |
|---|---|
| `TestServicesOf`: svchost PID → servis | 85 svchost süreci eşlendi (ör. `RpcEptMapper, RpcSs`, `LSM`) |
| Canlı API, servis adları | `svchost.exe · Dnscache` → 8.8.8.8:53, `svchost.exe · WpnService` → 172.211.123.248:443 |
| `TestAskModeEndToEnd` (genişletilmiş) | Sor modunda engellenen: "Sor modu: kuralı yok, izin bekliyor"; kuralla engellenen: "Kural 73: … (engelle, out)"; Explain doğru kuralı / LAN serbestliğini veriyor. PASS |
| Canlı servis: duvar açık + bir curl kopyasına engel kuralı | Kopya engellendi (çıkış 7), normal curl 301 döndü. Engellenenler: `curl-engelli.exe → 140.82.121.4:443 (www.github.com, GB, GitHub, Inc.) Kural 43`. Diğer 24 bağlantının kararı "Kural yok: varsayılan izin". Grafikte 1 engel görüldü. Sonra kural silindi ve duvar kapatıldı (0 kural, 0 filtre). |
| Arayüz (tarayıcı) | Grafik ve araç ipucu ("05:02:20 – 05:02:30 · 6 yeni bağlantı · 1 engellenen"), engellenenler tablosu ve servis adlı svchost satırları görüldü; konsol hatası yok |
| Bellek | Servis yaklaşık 32 MB |
