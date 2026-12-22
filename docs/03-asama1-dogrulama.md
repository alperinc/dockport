# Aşama 1 — doğrulama kaydı (2026-12-19, Windows 10 Pro 19045, yönetici değil)

Derleme: Go 1.27.5 (`D:\go`), `go vet ./...` temiz, `bin/dockport.exe` 4.6 MB.

| Test | Yöntem | Sonuç |
|---|---|---|
| PID eşleme | Node süreci 1.1.1.1:443'e bağlandı + 127.0.0.1:47123 dinleyici/istemci açtı; `netstat -ano` ile karşılaştırıldı | 4 soketin tamamı aynı PID, yerel/uzak adres ve `node.exe` yoluyla görüldü |
| Gelen/giden | Dinleyiciye kabul edilen soket | `in`, istemci soketi ve 1.1.1.1 bağlantısı `out` |
| Sistem geneli | netstat (LISTENING olmayan ve PID≠0 TCP) ile dockport `snapshot` sayısı | 51 = 51 |
| Canlı izleme | `watch` çalışırken bağlantı açıldı/kapandı | 3 `+` olayı ilk saniyede, 3 `-` olayı süreç çıkınca |
| Uygulama özeti | `apps` | Gerçek uygulamalar (chrome, SearchApp…) tam yollarıyla gruplandı |

## Bilinen sınırlamalar (aşama 1)

- Yönetici olmadan 248 soketin sahibi olan 22 PID'in (korumalı servisler) yolu okunamıyor → `(erişim yok)`. Aşama 2'de servis LocalSystem olarak çalışacak.
- Yoklama 1 sn aralıklı: 1 sn'den kısa ömürlü bağlantılar kaçabilir. Kesin yakalama ETW (aşama 2) ile.
- UDP için yalnızca yerel bağlamalar var (IP Helper uzak adres vermez); UDP akışları ETW/WFP ile gelecek.
- Yön tespiti, sezgisel: "yerel port aynı sürecin dinlediği bir port" ise gelen.
- Domain, ülke, ASN, veri kullanımı henüz yok (aşama 2 ve 5).
