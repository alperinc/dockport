# Dockport

Windows 10/11 x64 için yerel ağ izleme ve güvenlik duvarı uygulaması. Hangi programın nereye bağlandığını gösterir, istemediğini engeller. Hesap, bulut servisi ve telemetri yoktur; çekirdek sürücüsü kurmaz.

![Genel bakış](docs/img/genel-bakis.png)

> Erken sürüm (0.9.1). Kurulum paketi henüz imzalı değildir ve hazır indirme yoktur; kaynaktan derlenir.

## Özellikler

- **Ağ etkinliği:** canlı ve geçmiş bağlantılar; uygulama, domain, ülke, sağlayıcı ve karara göre süzme ve gruplama; CSV/JSON dışa aktarma.
- **Güvenlik duvarı:** uygulama, IP ve domain kuralları, "yalnızca yerel ağ" seçeneği, değişiklik günlüğü, geri alma ve yedekleme. Varsayılan olarak kapalıdır.
- **Sor modu:** kuralı olmayan bir program internete çıkmak isteyince sorar (isteğe bağlı).
- **Cihazlar:** yerel ağdaki cihazları tarar, tanımadığın bir cihaz bağlanınca haber verebilir (isteğe bağlı).
- **Listeler:** reklam, telemetri, zararlı yazılım ve oltalama domainlerini işaretler; kendiliğinden engellemez.
- **Ülke ve ağ bilgisi:** çevrimdışı veritabanından okunur.

## Ekran görüntüleri

| Ağ etkinliği | Uygulamalar |
|---|---|
| ![Ağ etkinliği](docs/img/ag-etkinligi.png) | ![Uygulamalar](docs/img/uygulamalar.png) |
| **Cihazlar** | **Güvenlik duvarı** |
| ![Cihazlar](docs/img/cihazlar.png) | ![Güvenlik duvarı](docs/img/guvenlik-duvari.png) |

![Listeler](docs/img/listeler.png)

Görüntülerdeki bağlantılar gerçektir, gizlilik için süzülmüştür. Cihazlar sayfasındaki cihazlar örnektir.

## Nasıl çalışır

- Bağlantılar ve DNS sorguları Windows'un kendi kaynaklarından (IP Helper, ETW) okunur.
- Engelleme, Windows Filtreleme Platformu'nun kullanıcı modu API'siyle yapılır. Filtreler dinamiktir: servis durur veya kaldırılırsa Windows hepsini kendiliğinden siler.
- Arayüz yalnızca `127.0.0.1` üzerinde sunulur; değişiklik yapmak belirteç ister.

## Bilinen sınırlar

- Sürücü olmadığı için Sor modunda ilk bağlantı denemesi bekletilmez, düşer; izin verince sonraki deneme bağlanır.
- Domain engeli IP tabanlıdır. Aynı IP'yi paylaşan başka siteler de etkilenebilir.
- Tarayıcının kendi "Güvenli DNS" özelliği açıksa bazı bağlantılarda domain adı görünmez.
- Cihaz türleri tahmindir; Dockport bir cihazı ağdan çıkaramaz.

## Gizlilik

Bağlantı geçmişi (`C:\ProgramData\Dockport\history.db`, 30 gün) ve cihaz listesi (`%LOCALAPPDATA%\Dockport\devices.json`) bu bilgisayarda kalır. Dockport'un internete kendi yaptığı istekler:

- haftalık liste güncellemesi (Listeler sayfasından kapatılabilir),
- domain kurallarının DNS çözümlemesi.

Cihaz taraması yalnızca istenince ve yalnızca yerel ağda çalışır.

## Derleme

```powershell
.\build.ps1
```

Exe'ler `bin\`, kurulum paketi `dist\Dockport-<sürüm>-x64.msi` olarak oluşur.

Gerekenler: Go (1.26.0 veya üstü), Windows SDK (`rc.exe`), MSVC (`cvtres.exe`) ve .NET SDK (WiX 5 NuGet'ten gelir). Liste ve ülke verileri ilk derlemede `build\fetch-data.ps1` ile indirilir.

## Kullanım

```powershell
# Kurulum: dist\Dockport-<sürüm>-x64.msi (çift tıklama) → Başlat menüsünde "Dockport"
# Normal kaldırma: Ayarlar › Uygulamalar › Dockport (geçmiş korunur)
# Geçmiş dahil tamamen kaldırma (yönetici):
msiexec /x dist\Dockport-<sürüm>-x64.msi PURGEDATA=1

# Komut satırı (kurulumdan sonra, normal kullanıcı):
$B = "C:\Program Files\Dockport\dockport.exe"
& $B status
& $B export connections -format csv -since 24h -o baglantilar.csv
& $B fw block-app "C:\Program Files\Uygulama\app.exe"   # internetini kes (-lan: yalnızca yerel ağ)
& $B fw block-domain ornek.com
& $B fw status       # ayrıca: log, undo, off/on, export -o yedek.json, import yedek.json
# geliştirme: .\bin\dockport.exe service install | uninstall -purge (MSI yerine)
.\bin\dockport.exe status
.\bin\dockport.exe conns -q chrome
.\bin\dockport.exe dns
.\bin\dockport.exe history -q wikipedia -since 24h
.\bin\dockport.exe history -dns -q example.org
.\bin\dockport.exe usage -since 24h
.\bin\dockport.exe snapshot | apps | watch     # servis gerektirmez
.\bin\dockport.exe lan                          # yerel ağdaki cihazları tara (servis gerektirmez)
```

## Belgeler

- [Sürüm notları](CHANGELOG.md)
- [Mimari analizi](docs/01-portmaster-mimari-analizi.md), [yol haritası](docs/02-yol-haritasi.md)
- [Güvenlik duvarı](docs/06-asama4-dogrulama.md), [Sor modu](docs/09-asama6-dogrulama.md), [cihaz taraması](docs/10-cihaz-taramasi.md)

## Lisans

GPL-3.0-or-later, bkz. [LICENSE](LICENSE). Bazı bölümler [Portmaster](https://github.com/safing/portmaster) (GPL-3.0) kodundan uyarlanmıştır. Dockport, Safing ile bağlantılı değildir. Üçüncü taraf bileşenler ve veri kaynakları: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
