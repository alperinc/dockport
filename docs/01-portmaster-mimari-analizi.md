# Portmaster mimari analizi (Windows yolu)

Kaynak: [safing/portmaster](https://github.com/safing/portmaster) (GPL-3.0), referans olarak incelendi; `internal/iphelper` ve `internal/socket` ondan uyarlandı. Kaynağın kendisi bu depoda bulunmaz.

## 1. Ağ bağlantıları nasıl yakalanıyor?

| Katman | Dosya | Özet |
|---|---|---|
| Kernel sürücüsü (WFP callout, Rust) | `windows_kext/driver/src/*`, `windows_kext/PacketFlow.md` | ALE_AUTH_CONNECT (giden ilk paket) ve INBOUND_IPPACKET (gelen) katmanlarında filtre. İlk paket emilir (absorb/pend), servise olay gönderilir, karar gelince paket yeniden enjekte edilir. Kararlar sürücüde bir bağlantı önbelleğinde tutulur. |
| Sürücü ↔ servis protokolü | `windows_kext/protocol`, `windows_kext/kextinterface/*.go` | `\\.\<driverName>` aygıtına `DeviceIoControl` + okuma; komutlar: Verdict, UpdateVerdict, ClearCache, GetVersion, BandwidthStats, CleanEndedConnections. |
| Go tarafı | `service/firewall/interception/interception_windows.go`, `windowskext2/*` | Sürücüyü servis olarak kurar/başlatır (`portmaster-kext.sys`), paketleri `packet.Packet` kanalına aktarır, 1 sn'de bir bant genişliği istatistiği ister. |

**Önemli:** Depoda imzalı `.sys` yok. Sürücü kaynak olarak var; Windows 10/11'de yüklenmesi için Microsoft **attestation/HLK imzası** (EV kod imzalama sertifikası + Partner Center hesabı) gerekir. Test imzası (`bcdedit TESTSIGNING ON`) Secure Boot'u fiilen devre dışı bırakır → gereksinimimizle ("Windows güvenlik mekanizmaları korunmalı") çelişir.

## 2. Bağlantı → uygulama eşleştirme

- `service/network/iphelper/*`: `iphlpapi.dll` `GetExtendedTcpTable` / `GetExtendedUdpTable` (OWNER_PID tabloları) ile soket → PID.
- `service/network/state/*`: Bu tabloları önbellekleyip yerel adres/port ile arama (`lookup.go`, `tcp.go`, `udp.go`).
- Sürücü yolunda PID zaten paketle birlikte gelir (`windowskext2/packet.go`); IP Helper yedek/ön-doğrulama olarak kalır.
- `service/process/*`: PID → yürütülebilir yol, komut satırı, üst süreç, imza/etiketler (svchost servis adı vb. `tags/`).
- `service/profile/*`: Yürütülebilir dosya parmak izi → uygulama profili (ayarlar ve kurallar profil başına).

## 3. DNS izleme

İki mekanizma:
1. **Yerel DNS sunucusu** (`service/nameserver`, `service/resolver`): Portmaster sistem DNS'ini 127.0.0.1:53'e yönlendirir, sorguları kendisi çözer; böylece IP ↔ domain eşlemesi ve domain engelleme yapılır.
2. **ETW DNS istemci izleme** (`service/firewall/interception/dnsmonitor`, `windows_core_dll/dllmain.cpp`): `Microsoft-Windows-DNS-Client` sağlayıcısı (GUID `1C95126E-7EEA-49A9-A3FE-A378B03DDB4D`) olaylarından `QueryName`, `QueryResults`, `ProcessId` alınır. C++ DLL aracılığıyla çalışır; yönetici yetkisi gerekir.

## 4. WFP ve sürücü kullanımı

Portmaster WFP'yi **yalnızca kernel callout** üzerinden kullanıyor: her bağlantı için dinamik karar (sor/izin ver/engelle), yönlendirme (DNS'i yerel sunucuya, SPN tüneli). Kullanıcı modu `FwpmFilterAdd0` statik filtreleri kullanılmıyor.

## 5. Güvenlik duvarı kuralları

- `service/firewall/master.go`: Karar zinciri (özel süreçler, yerel ağ, kapsam, profil uç noktaları, filtre listeleri, `prompt.go` ile kullanıcıya sorma).
- `service/profile/endpoints/*`: Kural sözdizimi (`+ example.com`, `- 1.2.3.0/24`, `+ AS1234`, `- TR`, port/protokol).
- `service/intel/filterlists/*`: Reklam/telemetri/zararlı listeleri (bloom filtresi + bbolt/DB indeksi). Liste verisi Safing güncelleme sunucusundan indirilir.
- `service/intel/geoip/*`: MaxMind biçimli `geoipv4.mmdb` / `geoipv6.mmdb` ile ülke + ASN (servis sağlayıcı).

## 6. Servis ↔ arayüz iletişimi

- `base/api/*`: `127.0.0.1:817` üzerinde HTTP REST + WebSocket (veritabanı abonelikleri). Yetkilendirme `authentication.go`.
- `desktop/angular` (UI) + `desktop/tauri` (pencere/tepsi kabuğu, Rust).

## 7. Bağlantı geçmişi

- `service/netquery/*`: SQLite (`zombiezen.com/go/sqlite`, saf Go). Canlı bağlantılar bellek içi DB'de; `history.db` ATTACH edilerek kalıcı geçmiş. Sorgu API'si `query_handler.go` (JSON sorgu dili), grafikler `bandwidth_chart_handler.go`.

## Dockport için sonuç

Yeniden kullanılacak (GPL-3.0, atıfla kopyalanıp uyarlanacak):
- `iphelper` + `socket` (bağlantı → PID) — **Aşama 1'de kullanıldı**
- `netquery` şeması/SQLite yaklaşımı (geçmiş)
- `profile/endpoints` kural sözdizimi
- `intel/filterlists` biçim çözücüsü (kendi kaynak listelerimizle), `geoip` mmdb okuyucu
- `dnsmonitor` ETW yaklaşımı (saf Go ETW tüketicisine taşınacak; C++ DLL gerektirmeden)

Yeniden kullanılmayacak / ertelenecek:
- Kernel sürücüsü: imza süreci tamamlanana kadar **sürücüsüz mimari** (bkz. yol haritası).
- SPN, güncelleme sunucusu, Safing hesabı, telemetri benzeri her şey.
- "Portmaster/Safing" adı ve logoları (`TRADEMARKS` dosyası gereği).
