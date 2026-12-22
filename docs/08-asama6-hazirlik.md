# Aşama 6 — hazırlık planı: imzalı WFP çekirdek sürücüsü (2026-12-22)

Bu belge bir karar belgesidir; henüz kod yok. Kaynaklar en sonda.

## 1. Sürücü neyi kazandırır, neyi kazandırmaz

Aşama 1–5'te istenen 12 özelliğin hepsi sürücüsüz çalışıyor. Sürücü yalnızca şunları mümkün kılar:

| Yetenek | Sürücüsüz (bugün) | Sürücüyle |
|---|---|---|
| Bağlantı anında "izin ver / engelle" sorusu | Yok. Kullanıcı mod WFP bağlantıyı bekletemez | ALE katmanında bağlantı bekletilir (pend), kullanıcı karar verince devam eder |
| Listedeki domainin ilk bağlantıdan engellenmesi | Yalnızca işaretleme (sizin kararınız). IP tabanlı engelleme ilk bağlantıyı kaçırabilir | DNS yanıtı çekirdekte yakalanıp engellenir |
| Bağlantı başına kesin bayt sayacı | ETW sayaçları (yaklaşık, olay kaybında eksik) | Paket düzeyinde |
| Gelen bağlantıların paket düzeyinde görünmesi | IP Helper/ETW ile görülüyor | Tam |

## 2. 2026 itibarıyla imza gerçeği (Microsoft belgelerinden doğrulandı)

1. **Nisan 2026 "Windows Driver Policy":** Windows artık eski çapraz imzalı (cross-signed) sürücülere varsayılan olarak güvenmiyor. Kapsamdaki sistemlerde **yalnızca WHCP imzalı** ya da Microsoft'un izin listesindeki çekirdek sürücüleri yüklenebiliyor.
   - Önce denetim (audit) modu var. Zorlama en az 30 gün, 250 saat çalışma ve 3 yeniden başlatmadan sonra devreye giriyor.
2. **Attestation imzası artık "yalnızca test amaçlı".**
   - Microsoft'un sürücü imzalama sayfası (güncelleme 2026-04-14) bunu böyle tanımlıyor.
   - Attestation imzalı sürücü "Windows Certified" sayılmaz ve Windows Update'te perakende kullanıcılara yayımlanamaz.
   - **Sonuç:** Yayımlanabilir bir Dockport sürücüsü için **HLK testlerinden geçip WHCP imzası almak** gerekiyor. Portmaster'ın kullandığı attestation yolu yeni bir ürün için artık yeterli değil.
   - Bir haber sitesi, attestation'ın 2027–2028'de tamamen kaldırılacağını yazıyor. Bunu Microsoft sayfalarında **doğrulayamadım**.
3. **Partner Center Donanım Geliştirici Programı'na kayıt için:**
   - **EV kod imzalama sertifikası** gerekli.
   - **Şirket bilgisi veya D-U-N-S numarası**, şirket adına sözleşme imzalayabilecek bir yasal temsilci ve bir Microsoft Entra ID genel yönetici hesabı isteniyor.
   - Kayıt ücreti belirtilmemiş.
   - Kabul edilen sertifika sağlayıcıları: Certum, DigiCert, GlobalSign, IdenTrust, Sectigo, SSL.com.
4. **WFP sürücüleri için HLK testi var:** `SoftwareDevice.FilterDriver.WindowsFilteringPlatform`.
   - Test için ayrı bir HLK test bilgisayarı gerekiyor. Ürün, HLK istemcisinden önce bu bilgisayara kurulur.
   - Bunlara ek olarak bir HLK Controller bilgisayarı da gerekir.
5. **Yön:** Microsoft'un Windows Resiliency Initiative'i, güvenlik yazılımlarını çekirdekten kullanıcı moduna taşımayı hedefliyor.
   - Yeni bir üçüncü taraf çekirdek sürücüsü bu yönün tersine gidiyor.
   - Bu girişimin WFP callout sürücülerine ne zaman ve nasıl dokunacağına dair birincil bir kaynak bulamadım.

## 3. Maliyet ve süre (tahmini)

| Kalem | Maliyet | Süre |
|---|---|---|
| Şirket / D-U-N-S kaydı (yoksa) | Ülkeye göre değişir; D-U-N-S genelde ücretsiz | 1–4 hafta |
| EV kod imzalama sertifikası | Yılda yaklaşık 250–700 USD (bayiye göre). Sertifikalar en fazla ~460 gün geçerli, yani her yıl yenilenir. Bulut HSM veya donanım anahtarı | Doğrulama 1–2 hafta |
| HLK test ortamı | En az iki fiziksel bilgisayar (Controller + test makinesi) | 1–2 hafta kurulum |
| Sürücü geliştirme (WFP callout: ALE bekletme, DNS, sayaçlar) | Geliştirme emeği | 2–3 ay |
| HLK geçişi ve Partner Center gönderimi | — | 2–4 hafta; ilk denemede geçmeyebilir |
| Bakım | Her büyük Windows sürümünde yeniden test ve imza; çekirdek hatası mavi ekran demek | Sürekli |

## 4. Teknik tasarım (sürücü yolu seçilirse)

- **Ayrı bileşen:** `driver/` dizini, ayrı MSI özelliği, **varsayılan olarak kapalı**.
  - Sürücü yoksa Dockport bugünkü gibi sürücüsüz çalışır.
  - Sürücü yüklenemezse (imza ya da politika engeli) uygulama sürücüsüz moda düşer.
- **Kapsam bilinçli olarak dar tutulur:**
  - ALE_AUTH_CONNECT ve ALE_AUTH_RECV_ACCEPT katmanlarında bağlantıyı bekletme ve karar verme.
  - DNS yanıtlarını izleme.
  - Paket yakalama ya da paket değiştirme yok. Böylece HLK yüzeyi ve çökme riski küçük kalır.
- **Başlangıç türü:** `DEMAND_START` (Portmaster `BOOT_START` kullanıyor). Böylece sürücü bozulsa bile sistem açılır.
- **Hata halinde açık kalma (fail-open):**
  - Servis cevap vermezse bekleyen bağlantılar zaman aşımında izin alır.
  - Servis kapanınca filtreler dinamik oturumla birlikte kalkar. Bu, bugünkü geri alınabilirlik garantisinin devamıdır.
- **Portmaster'ın Rust sürücüsü** (`portmaster-kod/windows_kext`, GPL-3.0) yalnızca referans olarak kullanılır. Kod kopyalanırsa GPL atfı korunur. "Portmaster" adı tescilli marka olduğundan (TRADEMARKS) kullanılmaz.
- **Geliştirme ve test:**
  - Yalnızca ayrı bir sanal makinede, test imzasıyla yapılır.
  - **Bu bilgisayarda test-signing hiçbir zaman açılmaz** (proje kısıtı: "Sürücü imzası ve Windows güvenlik mekanizmaları korunmalı").

## 5. Öneri

**Önerilen: Aşama 6'yı sürücüsüz "sor" modu olarak yapmak; sürücüyü erteleyip yalnızca bir şirket ve EV sertifikası hazır olduğunda ele almak.**

Sürücünün en çok istenen kazancı bağlantı anında sormaktır. Bunun büyük kısmı sürücü olmadan da yapılabilir:

1. **"Sor" modu (isteğe bağlı, varsayılan kapalı):**
   - Kuralı olmayan yeni bir uygulama için kullanıcı modu WFP'de bir engelleme filtresi eklenir. Bu filtre bugünkü dinamik oturumda tutulur, yani geri alınabilir.
   - `FwpmNetEventSubscribe` ile düşürülen bağlantı olayı (uygulama, hedef, port) yakalanır.
   - Arayüz ve tepsi bildirimi "X uygulaması Y'ye bağlanmak istedi: İzin ver / Engelle" diye sorar.
   - "İzin ver" denince filtre kalkar ve uygulamanın sonraki denemesi geçer.
   - **Fark:** İlk bağlantı denemesi bekletilmez, düşer. Uygulamaların çoğu zaten yeniden dener.
2. **Bildirimler:** Yeni uygulama ilk kez ağa çıktığında, ya da zararlı/oltalama listesindeki bir domain sorgulandığında tepsi bildirimi gösterilir.
3. **Sürücü yolu için hazırlık listesi** (sizin yapmanız gerekenler): şirket ve D-U-N-S, EV sertifikası, Partner Center kaydı, iki fiziksel test bilgisayarı. Bunlar hazır olduğunda 4. bölümdeki tasarımla Aşama 7 olarak başlanır.

## Kaynaklar

- Microsoft — The Windows Driver Policy: https://support.microsoft.com/en-us/windows/hardware/drivers/the-windows-driver-policy
- Microsoft — Driver signing offerings: https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/driver-signing-offerings
- Microsoft — Attestation signing: https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-attestation
- Microsoft — Code signing requirements (CA listesi): https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-reqs
- Microsoft — Hardware program registration: https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/hardware-program-register
- Microsoft — WFP drivers HLK testing prerequisites: https://learn.microsoft.com/en-us/windows-hardware/test/hlk/testref/windows-filtering-platform--wfp--drivers-testing-prerequisites
- Microsoft — Windows Resiliency Initiative: https://blogs.windows.com/windowsexperience/2025/06/26/the-windows-resiliency-initiative-building-resilience-for-a-future-ready-enterprise/
- EV sertifika fiyatları (bayi sayfaları, liste fiyatı olmayabilir): https://www.ssl.com/products/software-integrity/code-signing/ev/ , https://sslinsights.com/digicert-vs-sectigo-code-signing/
- Doğrulanamayan iddia (attestation'ın kaldırılması): https://windowsforum.com/news/april-2026-windows-11-driver-security-whcp-replaces-cross-signing-default.412194/
