# Aşama 3 — arayüz, raporlar, kurulum paketi (2026-12-22)

## Ne eklendi

| Bileşen | Dosya | Not |
|---|---|---|
| Web arayüzü | `src/internal/ui/web/` | Servis tarafından `127.0.0.1:47811/` adresinde sunulur. Vanilla JS/CSS, dış kaynak yok, sıkı CSP (`default-src 'self'`). Açık/koyu tema. Sayfalar: Genel bakış, Bağlantılar, Uygulamalar, DNS, Geçmiş, Hakkında |
| Masaüstü kabuğu | `src/cmd/dockport-ui` | `go-webview2` (MIT) ile sistemdeki WebView2'yi kullanan pencere; tek örnek; servis kapalıysa uyarı verir. Veri tutmaz |
| Raporlar | `src/internal/report`, `GET /api/v1/export/{live,connections,dns,usage}?format=csv\|json` | CSV: UTF-8 BOM (Excel'de Türkçe karakterler), formül enjeksiyonu koruması (`=`,`+`,`-`,`@` ile başlayan hücreler) |
| CLI | `dockport export live\|connections\|dns\|usage -format csv\|json -o dosya` | |
| Windows kaynakları | `build/res/*.rc`, `src/tools/mkicon`, `src/tools/fixsyso` | İkon, manifest (asInvoker, PerMonitorV2 DPI), sürüm bilgisi. Yerel Windows SDK `rc.exe` + MSVC `cvtres.exe`; `fixsyso`, cvtres'in `@comp.id` sembolünü Go bağlayıcısının atladığı debug sembolüne çevirir |
| MSI | `installer/` (WiX 5, MS-RL) | `C:\Program Files\Dockport`, LocalSystem servis (otomatik, hata sonrası 5 sn'de yeniden başlatma), Başlat menüsü kısayolu, Programlar ve Özellikler kaydı |
| Tek komutla derleme | `build.ps1` | ikon → kaynaklar → `go vet` → exe'ler → MSI + SHA256 |

## Doğrulama

| Test | Sonuç |
|---|---|
| MSI kurulumu | `msiexec /i` çıkış 0; servis `"C:\Program Files\Dockport\dockport.exe" service`, AUTO_START, LocalSystem; FAILURE_ACTIONS RESTART 5000 ms |
| Kurulum dizini izinleri | `BUILTIN\Users`: yalnızca ReadAndExecute → LocalSystem servis ikilisi standart kullanıcı tarafından değiştirilemez (aşama 2'deki risk kapandı) |
| Arayüz (tarayıcı + masaüstü penceresi) | Gerçek verilerle: 137 açık bağlantı, 13 uygulama, chrome 54 MB alınan, DNS listesi; pencere başlığı ve ikonu doğru, ikinci başlatma yeni süreç açmıyor |
| Geçmiş arama | "chrome" araması geçmişteki gerçek bağlantıları döndürdü |
| CSV/JSON | CSV BOM `EF BB BF`; 317 satır = API'nin döndürdüğü 317 kayıt; JSON geçerli |
| API koruması | `Origin: https://evil.example` → 403; `Host: evil.example` → 403 |
| DNS engeli gözlemi | `example.org` bu makinede yerel çözücü tarafından `0.0.0.17` (Portmaster engel yanıtı) ile engelli; Dockport DNS kaydını gösterdi, bağlantı olmadığını doğru yansıttı |
| Yükseltme | 0.3.0 → 0.3.1 `msiexec /i` çıkış 0; tek ARP kaydı (0.3.1), servis yeni sürümle çalışıyor |
| Kaldırma | `msiexec /x … PURGEDATA=1` çıkış 0: servis yok (1060), ETW oturumu yok, `Program Files\Dockport`, `ProgramData\Dockport`, kısayol, `HKLM\Software\Dockport`, ARP kaydı silindi |

Testlerde bulunup düzeltilenler: "en çok veri" listesinde 0 B uygulamalar; tekrar ediyormuş gibi görünen DNS UDP satırları (yerel port sütunu eklendi, port 53 akışları 10 sn sessizlikte kapanıyor).

## Bilinen sınırlamalar

- MSI ve exe'ler **imzasız**. Yayın için bir kod imzalama sertifikası (OV/EV) ile `signtool` imzası gerekir; aksi halde SmartScreen uyarısı çıkar. `build.ps1`'e imza adımı sertifika olduğunda eklenecek.
- Normal kaldırma (Ayarlar › Uygulamalar) geçmişi korur; silmek için `msiexec /x Dockport-<sürüm>-x64.msi PURGEDATA=1`.
- MSI arayüzü varsayılan (sihirbaz sayfası yok); lisans sayfası eklenebilir.
- Arayüz şimdilik salt-okunur; izin/engelleme kontrolleri aşama 4'te.
