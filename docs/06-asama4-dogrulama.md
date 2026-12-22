# Aşama 4 — güvenlik duvarı (WFP, sürücüsüz) (2026-12-22)

## Tasarım

| Konu | Karar |
|---|---|
| Uygulama katmanı | Windows Filtreleme Platformu (WFP) **kullanıcı modu** API'si (`fwpuclnt.dll`), cgo'suz Go bağlaması: `src/internal/wfp`. Çekirdek sürücüsü yok. Yapı düzenleri ve GUID'ler Windows SDK 10.0.26100 başlıklarından doğrulandı; boyutlar `init()` içinde denetlenir |
| Geri alınabilirlik | **Dinamik WFP oturumu**: servis durduğunda, çöktüğünde veya kaldırıldığında Windows tüm Dockport filtrelerini kendiliğinden siler. Kalıcı (boot-time) filtre kullanılmaz; Dockport'suz bir sistemde Dockport engeli kalamaz |
| Kural saklama | `history.db` içinde `fw_rules` (ID'ler hiç yeniden kullanılmaz), `fw_changes` (her değişikliğin önceki/sonraki hali), `fw_settings`. Servis başlarken kurallar yeniden uygulanır |
| Geri alma | Her işlem (ekle, değiştir, sil, aç/kapat, içe aktar) günlüğe yazılır; `undo` en son geri alınmamış işlemi tersine çevirir. JSON yedek / geri yükleme |
| Windows Güvenlik Duvarı | Değiştirilmez. Dockport kendi alt katmanına filtre ekler; WFP'de her alt katman ayrı karar verir ve engel kazanır, yani Dockport izinleri başka bir güvenlik ürününün engelini **gevşetemez** |
| Katmanlar | `ALE_AUTH_CONNECT_V4/V6` (giden), `ALE_AUTH_RECV_ACCEPT_V4/V6` (gelen) |
| Ağırlıklar | uygulama engeli 10 < uygulama istisnaları (yerel döngü / LAN) 12 < IP ve domain engeli 14 |

### Kural türleri

- **Uygulama** (`FWPM_CONDITION_ALE_APP_ID`): *Engelle* veya *yalnızca yerel ağ* (127/8, 10/8, 172.16/12, 192.168/16, 169.254/16, 100.64/10, çok noktaya yayın, fe80::/10, fc00::/7). Yön: giden / gelen / her ikisi.
  - **Yerel döngü (127.0.0.1, ::1) her zaman açık kalır.** curl, Python ve Node gibi programlar kendi içlerinde 127.0.0.1 üzerinden soket çifti kurar. Testte yerel döngüyü de kesen ilk sürümde engellenen curl 8.13 çöktü (0xC0000005: çözümleyici iş parçacığı başlatılamadı).
- **IP / CIDR** (`FWPM_CONDITION_IP_REMOTE_ADDRESS`): yerel döngüyü içeren aralıklar ve `/0` reddedilir.
- **Domain**: domain ve alt domainleri. IP'ler iki yoldan öğrenilir: kural eklenince ve her 10 dakikada bir yapılan çözümleme, ayrıca ETW DNS-Client olaylarındaki gerçek yanıtlar (CNAME zinciri dahil).

Kural eklenince eşleşen **açık IPv4 TCP bağlantıları** `SetTcpEntry(DELETE_TCB)` ile kapatılır; ALE filtreleri yalnızca yeni bağlantılara karar verir.

Korumalar:
- Dockport'un kendi servisi engellenemez.
- Kritik Windows süreçleri engellenemez (svchost, lsass, services, wininit, csrss, smss, winlogon, spoolsv). Bunları engellemek DNS'i ve Windows Update'i keser; arayüz bunlar için düğme göstermez.
- Aynı hedefte yönleri çakışan kurallar reddedilir.

### API güvenliği

- Okuma uçları (aşama 2'den beri):
  - yalnızca loopback,
  - Host başlığı denetimi,
  - Origin başlığı taşıyan istekler reddedilir.
- Yazma uçları (`POST/PATCH/DELETE /api/v1/firewall/...`) `X-Dockport-Token` başlığı ister. Belirteç 32 baytlık rastgele bir değerdir ve `C:\ProgramData\Dockport\api.token` dosyasında durur.
  - Dosyaya yalnızca SYSTEM, Administrators ve INTERACTIVE erişebilir; servis hesapları, ağ oturumları ve web sayfaları okuyamaz.
  - Masaüstü uygulaması belirteci yalnızca kendi kökenine (`http://127.0.0.1:47811`) verir.
  - Aynı adresi tarayıcıda açan kullanıcı **salt okunur** görünüm alır.

## Doğrulama (gerçek trafik, bu bilgisayar)

Not: Bu bilgisayarda Portmaster çalışıyor. Portmaster IP'ye doğrudan (DNS'siz) bağlantıları zaten engellediği için testler DNS ile çözülen hedeflerle yapıldı. Portmaster ayarlarına dokunulmadı.

| Test | Sonuç |
|---|---|
| IP engeli (`185.15.59.224`, www.wikipedia.org) | Önce 200 → kural sonrası curl çıkış 7 (bağlanamadı); github.com etkilenmedi (301) → `undo` sonrası 200 |
| Uygulama engeli (`curl.exe`) | curl internete çıkamıyor (çıkış 7); aynı anda PowerShell `Invoke-WebRequest` 200; curl → `127.0.0.1:47811` 200 (yerel döngü açık) |
| Yalnızca yerel ağ (`curl.exe -lan`) | wikipedia çıkış 7; yerel döngü 200; ağ geçidi `192.168.1.1` 200 |
| Domain engeli (`wikipedia.org`) | www. ve en. alt domainleri çıkış 7; github.com 301; kural çözülen IP'yi gösteriyor |
| Açık bağlantı kesme | github.com:443'e açık TcpClient → IP kuralı eklenince bağlantı listeden düştü; yazma denemesi "bağlantı zorla kapatıldı" |
| Gelen bağlantı | `node.exe` için gelen yön kuralı: WFP'de `ALE_AUTH_RECV_ACCEPT_V4/V6` üzerinde BLOCK (10) + yerel döngü PERMIT (12) kuruldu (`netsh wfp show filters`); 127.0.0.1 bağlantısı açık kaldı. LAN IP üzerinden uçtan uca test yapılamadı: bu bilgisayarda gelen bağlantılar kuraldan **önce de** mevcut koruma tarafından engelliydi |
| Etkinleştir / devre dışı / sil / geri al | Hepsi gerçek trafikle doğrulandı; günlükte "geri alındı" işaretleri doğru |
| Aç / kapat | `off` → WFP oturumu kapalı, 0 filtre, curl 301; `on` → filtreler geri, curl çıkış 7 |
| Yedek / geri yükleme | 2 kural dışa aktarıldı, silindi, içe aktarıldı (2 kural, yeni ID'ler, filtreler kuruldu); ikinci içe aktarmada kopyalar atlandı (0); biçimi yanlış dosya reddedildi; içe aktarma da `undo` ile geri alındı |
| **Çökme benzetimi** | Servis `Stop-Process -Force` ile öldürüldü: öncesi `netsh` 2 Dockport filtresi → sonrası **0**; curl hemen 200. Yarım kalan ETW oturumu yeni süreç tarafından devralındı |
| **Kaldırma** (verileri koruyarak) | `msiexec /x` 0; servis yok; `netsh` Dockport filtresi 0; curl 200; `history.db` korundu |
| **Yeniden kurulum** | Servis başlarken 2 kural kendiliğinden uygulandı (5 filtre), curl yeniden engelli |
| Belirteç | Tarayıcıda: yanlış belirteçle POST → 401; arayüz salt okunur, düğmeler devre dışı. Masaüstü uygulamasında: kural eklendi (WFP'de 4 filtre, curl engelli), "Sil" ve bildirimdeki "Geri al" çalıştı |
| Belirteç dosyası ACL'si | `INTERACTIVE Read`, `SYSTEM FullControl`, `Administrators FullControl` |
| Koruma | `svchost.exe` kuralı reddedildi; `127.0.0.1`, `::1`, `0.0.0.0/0`, `0.0.0.0/1` reddedildi (birim testi `internal/firewall/store_test.go`) |
| Kaynak | Servis çalışma kümesi ~21 MB |

Testlerden sonra test kuralları silindi; Dockport 0.4.0 kurulu, kural yok.

## Bilinen sınırlamalar

- **Domain engeli IP tabanlıdır.**
  - Aynı IP'yi paylaşan siteler (CDN) birlikte engellenebilir.
  - Tarayıcının kendi DNS-over-HTTPS'i açıksa Windows DNS istemcisi atlanır. O zaman Dockport yeni IP'leri yalnızca 10 dakikalık periyodik çözümlemeyle öğrenir.
  - Gerçek SNI/DNS düzeyinde engelleme sürücü gerektirir (aşama 6, isteğe bağlı).
- **Açık bağlantı kesme yalnızca IPv4 TCP içindir.** IPv6 ve UDP akışları yeni paketler/bağlantılar için engellenir, mevcut olan kendi zaman aşımıyla biter.
- **Uygulama kimliği dosya yoluna dayanır** (WFP AppID). Aynı yola kopyalanan başka bir exe de aynı kurala tabidir.
- **Gelen yön engeli uçtan uca test edilemedi.** Uçtan uca gelen engeli başka bir makineden test edilmeli: bu bilgisayarda gelen bağlantılar zaten engelliydi.
- **Belirteç, aynı kullanıcıyla çalışan programlara karşı koruma sağlamaz.** Aynı etkileşimli kullanıcıyla çalışan zararlı bir program belirteci okuyabilir; bu sınır Windows'un kendi kullanıcı ayrımıdır. Kuralları yalnızca yöneticinin değiştirebilmesi istenirse ayar olarak eklenebilir.
