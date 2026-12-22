# Üçüncü taraf bildirimleri

## Portmaster
- Kaynak: https://github.com/safing/portmaster
- Telif: Safing ICS Technologies GmbH
- Lisans: GPL-3.0 (bkz. `LICENSE`)
- Dockport'a alınan dosyalar (değişiklik: yalnızca import yolları / log shim'i):
  - `src/internal/iphelper/{get,iphelper,tables}.go` ← `service/network/iphelper/`
  - `src/internal/socket/socket.go` ← `service/network/socket/`
- "Portmaster" ve "Safing" Safing ICS Technologies GmbH'nin ticari markalarıdır; Dockport bu markaları kullanmaz ve Safing ile bağlantılı değildir.

## Go modülleri
- `github.com/tevino/abool` — MIT
- `golang.org/x/sys`, `golang.org/x/net` (DNS ileti ayrıştırıcı) — BSD-3-Clause
- `modernc.org/sqlite` (ve `modernc.org/libc`, `modernc.org/memory`...) — BSD-3-Clause; SQLite kendisi kamu malıdır (public domain)
- `github.com/google/uuid`, `github.com/dustin/go-humanize`, `github.com/mattn/go-isatty`, `github.com/ncruces/go-strftime`, `github.com/remyoudompheng/bigfft` — sqlite sürücüsünün bağımlılıkları (BSD/MIT)

Tam liste: `cd src && D:\go\bin\go.exe list -m all`
- `github.com/jchv/go-webview2`, `github.com/jchv/go-winloader` — MIT (masaüstü penceresi; Microsoft Edge WebView2 çalışma zamanı sistemde bulunur, paketlenmez)

## Programa gömülü veri
- `src/internal/lanscan/oui.txt.gz` — IEEE Registration Authority'nin herkese açık MA-L, MA-M ve MA-S kayıtlarından (https://standards-oui.ieee.org/) türetilen MAC öneki → üretici listesi

## Derleme araçları (dağıtılan pakete girmez)
- WiX Toolset 5 — MS-RL
- `github.com/oschwald/maxminddb-golang/v2` — ISC (MMDB okuyucu)

## Kurulum paketiyle dağıtılan veriler (`C:\Program Files\Dockport\data`)

Dockport bu dosyaları değiştirmeden dağıtır; haftalık otomatik güncelleme (kapatılabilir) aynı adreslerden indirir. İsteklerde yalnızca genel bir `User-Agent: Dockport/<sürüm>` gönderilir.

| Dosya | Kaynak | Lisans |
|---|---|---|
| `dbip-country-lite.mmdb` | DB-IP IP to Country Lite — https://db-ip.com | CC BY 4.0. Atıf: **IP Geolocation by DB-IP** (arayüzün her sayfasında, db-ip.com bağlantısıyla) |
| `dbip-asn-lite.mmdb` | DB-IP IP to ASN Lite — https://db-ip.com | CC BY 4.0, aynı atıf |
| `ads-adguard-dns.txt` | AdGuard DNS filter — https://github.com/AdguardTeam/AdGuardSDNSFilter | GPL-3.0 |
| `telemetry-windowsspyblocker.txt` | WindowsSpyBlocker spy kuralları — https://github.com/crazy-max/WindowsSpyBlocker | MIT |
| `malware-urlhaus.txt` | Malicious Hosts Blocklist — https://gitlab.com/malware-filter/urlhaus-filter (veri: URLhaus, abuse.ch) | CC0 |
| `phishing.txt` | Phishing Hosts Blocklist — https://gitlab.com/malware-filter/phishing-filter (veri: OpenPhish, PhishTank, IPThreat) | CC BY-SA 4.0 |

StevenBlack/hosts birleşik listesi, ticari olmayan kullanım koşullu alt kaynaklar (MVPS: CC BY-NC-SA 4.0, someonewhocares) içerdiği için **kullanılmaz**.
