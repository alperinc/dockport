# Sürüm notları

- Aşama 1 ✔ bağlantı izleme (IP Helper) — [docs/03-asama1-dogrulama.md](docs/03-asama1-dogrulama.md)
- Aşama 2 ✔ servis, ETW (DNS, Kernel-Network, Kernel-Process), domain eşleme, bayt sayaçları, SQLite geçmiş + arama — [docs/04-asama2-dogrulama.md](docs/04-asama2-dogrulama.md)
- Aşama 3 ✔ arayüz (masaüstü penceresi + yerel web), JSON/CSV raporlar, MSI kurulum paketi — [docs/05-asama3-dogrulama.md](docs/05-asama3-dogrulama.md)
- Aşama 4 ✔ güvenlik duvarı: uygulama / IP / domain kuralları, yalnızca-yerel-ağ modu, değişiklik günlüğü + geri alma, yedekleme; sürücüsüz WFP dinamik oturum — [docs/06-asama4-dogrulama.md](docs/06-asama4-dogrulama.md)
- Aşama 5 ✔ ülke/ASN (DB-IP Lite, çevrimdışı), reklam / telemetri / zararlı / oltalama listeleriyle işaretleme, haftalık otomatik güncelleme (kapatılabilir) — [docs/07-asama5-dogrulama.md](docs/07-asama5-dogrulama.md)
- Aşama 6 ✔ sürücüsüz Sor modu (kuralı olmayan programlara izin sorulur) ve tepsi bildirimleri — [docs/09-asama6-dogrulama.md](docs/09-asama6-dogrulama.md)
- 0.7.0: bağlantı başına karar nedeni, engellenen denemeler listesi, bağlantı grafiği, svchost servis adları — aynı belge
- 0.7.1: yeni arayüz teması (lacivert çerçeve, turuncu vurgu): simge şeridi, genel arama, sağda durum paneli, yüzen hızlı denetim çubuğu (güvenlik duvarı / Sor modu / duraklat) ve alt durum çubuğu. Web yazı tipi yok (ağ bağlantısı yok); Segoe UI Variable kullanılır.
- 0.7.2: Bağlantılar sayfası "Ağ etkinliği" oldu: açık bağlantılar / 10 dk / 1 sa / 24 sa / 7 gün kapsamı, karar, sağlayıcı, ülke, domain, uygulama, protokol ve yön süzgeçleri (sayılarla), domain / uygulama / ülke / sağlayıcıya göre gruplama, sıralama, sayfalama, açılır ayrıntı satırı ve satır başına eylem menüsü (uygulama / domain / IP engelle, süz, kopyala). Engellenen denemeler de listede.
- 0.7.3: Uygulamalar sayfası kart ızgarası oldu (Şu an bağlı / Kuralı olan / Son 7 gün). Her uygulamanın kendi sayfası var: istatistik kutuları (24 sa bağlantı, engellenen, alınan, gönderilen), domaine göre gruplanmış bağlantılar (açık / 1 sa / 24 sa), en çok bağlandığı yerler, engellenen denemeler ve uygulamaya özel internet erişimi ayarı (genel davranış / izin ver / yalnızca yerel ağ / engelle). Genel bakıştaki uygulama adları bu sayfaya götürür.
- 0.7.5: "Etkin" uygulama listesi Portmaster gibi son 10 dakikayı sayar (açık bağlantılar, biten bağlantılar, yerel döngü, DNS sorguları ve engellenen denemeler). Uygulamalar dosya adı yerine programın kendi açıklamasıyla (sürüm bilgisi) ve kendi simgesiyle gösterilir; ikisi de yerel .exe dosyasından okunur (`/api/v1/appinfo`, `/api/v1/icon`; ağ yolları reddedilir).
- 0.8.0: "Cihazlar" sayfası: yerel ağdaki cihazları isteğe bağlı tarama (ad, MAC, üretici, tür tahmini, açık portlar), cihaza ad ve tür verme, cihaza bağlanan uygulamalar. Ağ etkinliğinde yerel IP yerine cihaz adı görünür. Tarama masaüstü uygulamasında kullanıcı yetkisiyle çalışır — [docs/10-cihaz-taramasi.md](docs/10-cihaz-taramasi.md)
- 0.8.1: iPhone ve iPad'ler Cihazlar listesinde ayrı tür olarak görünür (62078 portu veya Apple duyurusu) ve uyurken de hatırlanır.
- 0.9.0: Cihazlar: isteğe bağlı yeni cihaz bildirimi (2 dakikada bir ping/ARP yoklaması, varsayılan kapalı, yalnızca daha önce taranan ağlarda), bağlanma geçmişi (30 gün) ve "Tanıyorum" onayı.
- 0.9.1: Windows bildirimleri kapalıysa Cihazlar sayfası bunu yazar.
