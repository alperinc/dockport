# Aşama 5 — ülke/ASN ve listeler (2026-12-22)

## Kararlar (kullanıcıyla)

| Konu | Karar | Neden |
|---|---|---|
| Liste kullanımı | **Yalnızca işaretleme**; engelleme yok. Kullanıcı istediği domain için tek tıkla güvenlik duvarı kuralı ekler | Listeyle toplu engelleme sürücüsüz yapılmak istenirse iki yol var, ikisi de kabul edilmedi: **IP tabanlı WFP** (ilk bağlantı kaçabilir, ortak CDN IP'lerinde başka siteleri de keser) ya da **hosts dosyası** (sistem dosyasını değiştirir, servis çökünce kalır). 53 numaralı port bu makinede dolu (Portmaster ve bir Windows servisi), bu yüzden yerel DNS çözücü de mümkün değil |
| Veri | Kurulum paketine gömülü, çevrimdışı çalışır | Hesap/bulut gerektirmez |
| Güncelleme | Haftalık otomatik, **Listeler** sayfasından kapatılabilir; "Şimdi güncelle" düğmesi | İlk otomatik kontrol kurulumdan 1 hafta sonra |
| Reklam listesi | AdGuard DNS filter (GPL-3.0) | StevenBlack birleşik listesi ticari olmayan kullanım koşullu kaynaklar içerdiği için çıkarıldı |

## Uygulama

- `src/internal/intel`
  - **Domain listeleri:** hosts, adblock (`||domain^`, `@@` istisnaları; yol, joker ve değiştiricili kurallar atlanır) ve düz liste biçimleri okunur. Tüm domainler sıralı tek bir bayt dizisinde tutulur ve ikili aramayla sorgulanır. Bir domain, listedeki üst domaini üzerinden de eşleşir.
  - **Ülke ve ASN:** `maxminddb-golang` (ISC) ile bellek eşlemeli okunur. Yerel ve özel adresler sorgulanmaz. 4096 kayıtlık önbellek var.
  - **Güncelleme:**
    - Yalnızca `sources.go`'daki sabit HTTPS adreslerinden indirilir, dosya başına en fazla 64 MB.
    - İndirilen dosya doğrulanır: veritabanı türü ve en az kayıt sayısı. Geçersiz dosya atılır, mevcut kopya korunur.
    - İçerik değişmediyse yazılmaz (SHA-256 karşılaştırması).
    - Yeni sürüm ayrı bir dosyaya yazılır, okuyucu değiştirilir, eski dosya silinir. Windows'ta bellek eşlemeli açık bir dosyanın üzerine yazılamaz.
- Uç noktalar:
  - `GET /api/v1/intel` (durum)
  - `GET /api/v1/intel/hits?since=&category=` (geçmiş DNS sorgularındaki eşleşmeler)
  - `POST /api/v1/intel/update` ve `POST /api/v1/intel/settings` (ikisi de belirteç ister)
- Bağlantılar, DNS sorguları, geçmiş ve CSV/JSON raporları `country`, `asn`, `org` ve `lists` alanlarını içerir. Veritabanı şeması değişmedi; bilgi sorgu anında eklenir.
- Arayüz:
  - Bağlantılar ve geçmişte "Konum / ağ" sütunu var. Ülke adları `Intl.DisplayNames` ile Türkçe gösterilir.
  - Domainlerin yanında liste etiketleri görünür.
  - Genel bakışa "Listelerdeki domainler" ve "Bağlantıların ülkeleri" kartları eklendi.
  - Yeni **Listeler** sayfası: kaynaklar, lisanslar, güncelleme ve eşleşmeler.
  - DB-IP atfı her sayfada görünür.

## Doğrulama (gerçek veri, bu bilgisayar)

| Test | Sonuç |
|---|---|
| Veri yükleme | 226.228 domain (AdGuard 207.607, telemetri 347, URLhaus 2.796, oltalama 15.500); ülke veritabanında 1,39 M, ASN veritabanında 1,17 M düğüm |
| Bellek | Liste kümesi heap'te 5,8 MB. Servis çalışma kümesi: aşama 4'te 21 MB; yükleme sonrası belleği iade etmeden 54 MB, iade ederek 30–34 MB |
| Ülke/ASN | 185.15.59.224 → NL, AS14907 Wikimedia; 140.82.121.3 → GB, AS36459 GitHub; 8.8.8.8 → US, AS15169 Google; 192.168.1.1 → yerel (sorgulanmaz) |
| Canlı etiketleme | curl ile sorgulanan `vortex.data.microsoft.com` → reklam+telemetri, `www.google-analytics.com` ve `doubleclick.net` → reklam; `www.wikipedia.org` ve `github.com` → işaretsiz. Chrome'un gerçek sorguları da yakalandı (`googleads.g.doubleclick.net`, `beacons*.gvt2.com`, …) |
| Güncelleme (gerçek) | Servis 6 kaynağın hepsini 4,3 sn'de indirdi ve doğruladı: "0 güncellendi, 6 değişmedi, 0 hata" (dosyalar kurulumla gelenlerle aynıydı); belirteçsiz istek 401 |
| Güncelleme (birim testi, yerel HTTP sunucusu) | İlk indirmede veriler yerine geçti; değişen liste değiştirildi ve eski dosya silindi; boş/geçersiz indirme önceki kopyayı korudu; başarısız kaynağın hatası durumda göründü; User-Agent yalnızca `Dockport/<sürüm>` |
| MSI | 0.4.0 → 0.5.0 yükseltme 0; veriler `C:\Program Files\Dockport\data` altında; kaldır/kur döngüsünde 0 WFP filtresi kaldı, geçmiş korundu |

Testte bulunup düzeltilenler:
- **Bellek iadesi:** Liste yüklendikten sonra boşta kalan bellek işletim sistemine geri verilmiyordu (`debug.FreeOSMemory` eklendi).
- **Hata görünmüyordu:** Yerel kopyası olmayan bir kaynağın indirme hatası arayüze yansımıyordu.
- **QUIC yönü (aşama 2'den kalan):** Servis başlamadan önce açılmış oturumlarda ilk görülen olay "alma" olduğunda UDP akışları "Gelen" sayılıyordu. Artık yerel geçici port → uzak iyi bilinen port kalıbı giden sayılıyor.

## Bilinen sınırlamalar

- **Ülke, IP'nin kayıtlı konumudur.** Anycast/CDN adresleri (Cloudflare, Google) kullanıcıya yakın sunucuyu değil, veritabanının seçtiği ülkeyi gösterir. Örneğin 188.114.96.0 "Kanada" görünüyor.
- **Etiketleme DNS'e dayanır.** Windows DNS istemcisini atlayan sorgular (tarayıcının kendi DNS-over-HTTPS'i) etiketlenmez.
- **AdGuard DNS filtresi geniştir.** Chrome'un `beacons*.gvt2.com` ağ kalitesi ölçümlerini de "reklam" olarak işaretler.
- **Veri tazeliği güncellemeye bağlıdır.** Otomatik güncelleme kapalıysa veriler kurulum tarihindeki haliyle kalır.
