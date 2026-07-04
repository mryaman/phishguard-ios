# PhishGuard 🛡️

**Oltalama (phishing) saldırılarını tanımana yardımcı olan eğitici bir iOS güvenlik aracı.**
An educational iOS security tool that helps you recognize phishing attacks.

Bu uygulama, Alsayed & Bilgrami (2017), *"E-Banking Security: Internet Hacking, Phishing Attacks, Analysis and Prevention of Fraudulent Activities"* (IJETAE) makalesindeki **karşı önlemler (countermeasures)** bölümünden esinlenerek geliştirilmiştir. Amacı saldırı yapmak değil, kullanıcıyı saldırıyı **tanımaya** ve korunmaya yönlendirmektir.

---

## Ne yapar?

**URL analizi** — Bir bağlantıyı yapıştırırsın, uygulama şu sinyalleri kontrol eder:
- HTTPS var mı / HTTP mi
- Alan adı yerine ham IP adresi
- URL içinde `@` işareti (gerçek hedefi gizler)
- Punycode / homograf harf taklidi (`xn--`)
- Marka adı sahte kök alanda (ör. `paypal.com.guvenlik.xyz`)
- Typosquatting — yazım hilesi (ör. `paypa1`, `arnazon`)
- Riskli üst düzey alan adları (`.xyz`, `.tk`, `.zip` …)
- URL kısaltıcılar, aşırı uzun adres, çok sayıda tire/alt alan

**E-posta metni analizi** — Bir e-postanın metnini yapıştırırsın, uygulama şunları arar:
- Aciliyet / tehdit dili ("24 saat içinde askıya alınacak!")
- Hassas bilgi talebi (şifre, PIN, kart no, CVV, OTP …)
- Genel selamlama ("Değerli müşteri")
- "Buraya tıkla" türü çağrılar
- Metindeki şüpheli bağlantılar (URL motoruyla)
- Görünen adres ≠ gerçek adres uyuşmazlığı
- Ödül / iade tuzakları

Her analiz **0–100 risk puanı**, bir seviye (Güvenli / Şüpheli / Tehlikeli) ve **her sinyal için eğitici açıklama** üretir. Türkçe/İngilizce arayüz desteği vardır.

---

## Kurulum (Xcode)

1. `PhishGuard` klasörünü bilgisayarına kopyala.
2. `PhishGuard.xcodeproj` dosyasına çift tıkla (Xcode 15.3 veya üzeri).
3. Üstteki cihaz seçiciden bir **iPhone simülatörü** seç (ör. iPhone 15).
4. **⌘R** ile çalıştır.

> Gerçek bir iPhone'a kurmak için: Xcode > Signing & Capabilities bölümünde kendi Apple ID'ni (Team) seç, `PRODUCT_BUNDLE_IDENTIFIER` değerini benzersiz bir şeyle değiştir (ör. `com.seninadin.phishguard`).

Proje **file-system-synchronized group** kullanır; yani `PhishGuard/` klasörüne yeni `.swift` dosyası eklersen Xcode otomatik tanır.

---

## Dosya yapısı

```
PhishGuard/
├── PhishGuard.xcodeproj/        # Xcode proje dosyası
└── PhishGuard/
    ├── PhishGuardApp.swift      # Giriş noktası
    ├── ContentView.swift        # Arayüz (URL / E-posta / Hakkında sekmeleri)
    ├── PhishingAnalyzer.swift   # Tespit motoru (tüm kurallar burada)
    ├── Localization.swift       # TR/EN dil yönetimi
    └── Assets.xcassets/         # Renk ve ikon
```

---

## ⚠️ Sorumluluk reddi

Bu araç **yalnızca eğitim amaçlıdır** ve kesin bir güvenlik garantisi vermez. Gerçek bir şüphe durumunda bankana **resmi kanaldan** (kart arkasındaki numara, resmi uygulama) ulaş. Uygulama hiçbir veriyi dışarı göndermez; tüm analiz cihazda yapılır.
