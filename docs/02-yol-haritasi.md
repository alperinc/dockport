# Dockport teknik yol haritası

## Temel mimari kararı: önce sürücüsüz

İmzalı bir WFP callout sürücüsü olmadan, Windows'un kendi imzalı bileşenleriyle şunlar yapılabilir:

| İhtiyaç | Sürücüsüz yöntem | Yetki |
|---|---|---|
| Bağlantı + PID | IP Helper `GetExtendedTcpTable/UdpTable` (Portmaster `iphelper`) | Kullanıcı |
| Gelen/giden ayrımı | Dinleyen soket tablosu ile yerel port eşleşmesi | Kullanıcı |
| DNS sorguları + PID | ETW `Microsoft-Windows-DNS-Client` | Yönetici (servis) |
| Uygulama bazlı izin, IP/port engelleme | WFP kullanıcı modu filtreleri (`FwpmFilterAdd0`, `FWPM_CONDITION_ALE_APP_ID`, `IP_REMOTE_ADDRESS`), kendi sublayer'ımız | Yönetici (servis) |
| Domain engelleme | DNS ETW + çözülen IP'lere WFP filtresi; ileride yerel DNS çözücü | Yönetici |
| Veri kullanımı | ETW `Microsoft-Windows-Kernel-Network` (PID başına TCP/UDP gönderilen/alınan bayt) | Yönetici |
| Ülke / ASN | Yerel mmdb (DB-IP Lite, CC BY 4.0) | — |

Geri alınabilirlik: Tüm WFP nesneleri tek bir Dockport sağlayıcı/sublayer GUID'i altında oluşturulur → "Tümünü kaldır" tek işlemle temizler. Servis kaldırıldığında da silinir. Sistem DNS ayarı değiştirilmez (yerel çözücü aşamasına kadar).

Sürücü (Portmaster `windows_kext` uyarlaması) yalnızca "bağlantıyı anlık sor" (prompt) ve paket düzeyi yönlendirme için gerekir; **Aşama 6**, EV sertifika + Microsoft attestation imzası sağlandıktan sonra.

## Bileşenler

- `src/` — Go modülü (`dockport`): servis çekirdeği + CLI
  - `internal/iphelper`, `internal/socket` — Portmaster'dan uyarlandı
  - `internal/monitor` — bağlantı anlık görüntüsü, yön tespiti, süreç adı
- Arayüz (Aşama 3): yerel HTTP API (yalnızca 127.0.0.1, rastgele belirteç) + WebView2 tabanlı hafif kabuk.

## Aşamalar

| # | Kapsam | Özellikler | Doğrulama |
|---|---|---|---|
| **1** ✔ | Gerçek zamanlı bağlantı izleme çekirdeği | 1, 2, 3 (IP/port/protokol/PID), 5 | `netstat -ano` ile çapraz kontrol; bilinen bir uygulamadan (curl) açılan bağlantının doğru PID/exe ile görünmesi |
| **2** ✔ | Servis + DNS + geçmiş | 8, 10, 3 (domain) | ETW DNS olayının `nslookup`/tarayıcı ile eşleşmesi; SQLite geçmişte arama |
| **3** ✔ | Arayüz + API + rapor | 12, arayüz | JSON/CSV dışa aktarımın canlı veriyle eşleşmesi |
| **4** ✔ | Güvenlik duvarı (WFP kullanıcı modu) | 6, 7, geri alma | Engellenen uygulamada `curl` hatası; kural silinince geri gelmesi; `netsh wfp show filters` |
| **5** ✔ | İstihbarat | 4, 9, 11 | Bilinen IP'lerin ülke/ASN'si; engelleme listesindeki domainin bloklanması; ETW bayt sayaçları |
| **6** ✔ (sürücüsüz) | (Opsiyonel) İmzalı WFP callout sürücüsü | Prompt, anlık karar | HLK/attestation imzalı sürücüyle Secure Boot açıkken |

## Lisans

- Dockport GPL-3.0-or-later. Portmaster'dan alınan her dosyanın başında kaynak ve telif bildirimi korunur; `THIRD_PARTY_NOTICES.md` tutulur.
- "Portmaster", "Safing" adları/logoları kullanılmaz.
- Üçüncü taraf veri: DB-IP Lite (CC BY 4.0, atıf gerekir), engelleme listeleri (her listenin kendi lisansı kontrol edilecek).
