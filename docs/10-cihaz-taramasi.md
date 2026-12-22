# Cihaz taraması (0.8.0)

"Cihazlar" sayfası, bağlı olunan yerel ağda yanıt veren cihazları gösterir. Kod: `src/internal/lanscan`. Sonuçlar hiçbir yere gönderilmez.

## Nasıl çalışır
1. Aralıktaki adreslere ICMP ping (yönetici izni gerekmez). Ping'e yanıt vermeyen ama ARP'ye yanıt veren cihazlar Windows komşu tablosundan bulunur.
2. MAC adresi komşu tablosundan, üretici IEEE kaydının gömülü kopyasından okunur (`oui.txt.gz`).
3. Ad: mDNS, SSDP/UPnP, NetBIOS ve yönlendiricinin DNS'i (yalnızca yerel ağdaki yönlendiriciye sorulur).
4. İsteğe bağlı: 72 TCP portu, HTTP başlığı, TLS sertifika adı, SSH tanıtımı, SNMP `sysDescr` ("public", salt okunur).
5. Tür tahmini. Kullanıcı ad ve tür verebilir.

## Güvenlik ve gizlilik kararları
- Tarama SYSTEM servisinde değil, masaüstü uygulamasında kullanıcı yetkisiyle çalışır. Sayfa ile uygulama arasındaki her çağrı belirteç ister; tarayıcı görünümü tarama yapamaz.
- Yalnızca özel IPv4 aralıkları, en fazla /20. Tam tarama yalnızca düğmeye basınca çalışır.
- UPnP açıklaması yalnızca duyuran cihazın kendi adresinden okunur; yönlendirme ve vekil sunucu izlenmez; yanıt boyutları ve süreler sınırlıdır.
- Kayıt: `%LOCALAPPDATA%\Dockport\devices.json`. Ağlar yönlendiricinin MAC adresiyle ayrılır; başka bir yerdeki aynı aralık karışmaz. "Listeyi sil" hepsini siler. MSI kaldırma bu dosyaya dokunmaz.
- Port taraması geçmişe tarama başına birkaç yüz kayıt ekler. Ağ etkinliği bunları varsayılan olarak gizler ve sayısını yazar (Diğer › Görünüm).

## Yeni cihaz bildirimi (0.9.0)
- Varsayılan kapalı. Açıkken tepsi süreci 2 dakikada bir ping ve ARP ile kimlerin bağlı olduğuna bakar; port taramaz. Yalnızca yeni görülen cihaza adı sorulur (NetBIOS, mDNS, yönlendirici DNS'i).
- Yalnızca daha önce elle taranan ağlar izlenir; kafe veya iş ağı kendiliğinden yoklanmaz.
- 5 yoklamayı (yaklaşık 10 dk) kaçıran cihaz "ayrıldı" sayılır; ayrılma saati son yanıtıdır. Uyuyan telefonlar yanlışlıkla ayrılmış görünebilir.
- "Tanıyorum" ile onaylanmayan bir cihaz en az 30 dk sonra dönerse yeniden bildirilir (en az bir cihaz onaylandıysa).
- MAC adresini değiştiren bir telefon yeni cihaz olarak görünür.
- Pencere ve tepsi `devices.json` dosyasını kilitleyerek ortak kullanır. Hareketler en fazla 30 gün / ağ başına 400 kayıt tutulur.

## Sınırlar
- Uyuyan veya misafir ağında yalıtılmış cihazlar görünmeyebilir. IPv6 taranmaz.
- Başka bir alt ağda (yönlendirici arkasında) yalnızca ping'e yanıt verenler bulunur ve MAC adresi görünmez.
- Tür bir tahmindir. Dockport bir cihazı ağdan çıkaramaz.
