# Aşama 2 — servis, ETW, DNS, geçmiş (2026-12-19)

## Ne eklendi

| Bileşen | Dosya | Not |
|---|---|---|
| Saf Go ETW tüketicisi | `src/internal/etw/etw_windows.go` | cgo / C++ DLL yok (Portmaster `windows_core_dll` yerine). Olay ID filtresi çekirdek tarafında uygulanır. |
| Olay ayrıştırıcıları | `src/internal/etw/parse.go`, `tdh_windows.go` | DNS-Client 3008, Kernel-Network TCP/UDP (sabit ofset, yüksek hacim), Kernel-Process 1/2 (TDH, sürüme göre değişen düzen) |
| Bağlantı takipçisi | `src/internal/tracker` | ETW akışları + IP Helper tablosu (başlangıçta açık bağlantılar) + PID'e göre IP→domain eşleme, bayt sayaçları |
| Geçmiş | `src/internal/history` | SQLite (`modernc.org/sqlite`, saf Go), WAL, 30 gün saklama, arama |
| Çekirdek, API, servis | `src/internal/core` | `127.0.0.1:47811` salt-okunur API, Windows servisi (LocalSystem, otomatik, hata sonrası yeniden başlatma) |

## Gerçek trafikle doğrulama

| Test | Sonuç |
|---|---|
| Parser ofsetleri | `etwdump` ile: DNS PID'i istemci süreçle aynı (Resolve-DnsName → powershell, curl → curl); TCP portları doğru; **UDP alma olaylarında yerel/uzak alanlar ters** → düzeltildi |
| Kısa bağlantı | curl → `www.wikipedia.org` 250 ms, 502 B / 125.7 KB; curl → `example.org` 119 ms, 425 B / 5.4 KB (1 sn yoklama bunları kaçırırdı) |
| Domain eşleme | Her iki curl bağlantısı DNS sorgusundan doğru domain'i aldı |
| UDP uzak uç | node → 1.1.1.1:53: 29 B gönderilen (sorgu boyutu), 61 B alınan (node'un raporladığı yanıtla aynı) |
| Gelen TCP | 127.0.0.1:47123 dinleyicisine kabul edilen bağlantı `in` |
| Kısa ömürlü süreç adı | İlk sürümde `(bilinmiyor)` → Kernel-Process başlatma olaylarıyla düzeltildi; curl.exe / node.exe doğru |
| Geçmiş arama | `history -q wikipedia`, `-proto udp`, `-dns` doğru kayıtları döndürdü |
| Veri dizini ACL | `C:\ProgramData\Dockport`: yalnızca SYSTEM + Administrators; standart kullanıcı erişimi reddedildi |
| Kaynak kullanımı | 95 sn test trafiğinde ~1.0 sn CPU (tek çekirdeğin ~%1'i), çalışma kümesi ~20 MB |
| Servis | `service install` → AUTO_START, LocalSystem; `logman query DockportTrace -ets` 3 sağlayıcı |
| Geri alma | `service uninstall -purge` → servis yok (1060), ETW oturumu yok, veri dizini silindi |

## Bilinen sınırlamalar

- Tarayıcıların kendi DoH/DNS-over-HTTPS çözücüsü (Chrome/Firefox "Güvenli DNS") Windows DNS istemcisini kullanmaz → bu sorgular görünmez; domain eşlemesi o bağlantılarda boş kalır. Çözüm: aşama 5'te yerel çözücü veya DoH uç noktalarını engelleme seçeneği.
- Dockport başlamadan önce açılmış bağlantıların başlangıç zamanı ve baytları yaklaşık (`source: "table"`, bayt sayımı başlangıçtan itibaren).
- Windows DNS olaylarında A sorgusu için `status=87` + boş sonuç kayıtları gerçek sistem davranışı; arayüzde filtrelenebilir.
- API şu an salt-okunur ve yerel; Host/Origin kontrolü var, belirteç doğrulaması yazma uçlarıyla birlikte (aşama 4) gelecek.
- Geliştirmede servis `D:\...\bin` yolundan çalışıyor. Yayında yalnızca yöneticinin yazabildiği `C:\Program Files\Dockport` altına kurulmalı (aksi halde LocalSystem servisi yetki yükseltme riski taşır) — aşama 3 kurulum paketi.
