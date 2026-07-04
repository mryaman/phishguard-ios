//
//  PhishingAnalyzer.swift
//  PhishGuard
//
//  Kural tabanlı phishing tespit motoru. Tamamen savunma amaçlıdır:
//  bir URL veya e-posta metnindeki şüpheli işaretleri saptar ve
//  kullanıcıya risk seviyesi + eğitici açıklama sunar.
//
//  A rule-based phishing DETECTION engine. Purely defensive: it flags
//  suspicious signals in a URL or email text and returns a risk score
//  plus an educational explanation.
//

import Foundation

// MARK: - Modeller / Models

enum RiskLevel: String {
    case safe        // Güvenli görünüyor
    case suspicious  // Şüpheli
    case dangerous   // Tehlikeli

    /// Skora göre seviye belirle (0-100)
    static func from(score: Int) -> RiskLevel {
        switch score {
        case ..<25:  return .safe
        case 25..<60: return .suspicious
        default:      return .dangerous
        }
    }
}

/// Tespit edilen tek bir sinyal (ipucu).
struct Signal: Identifiable {
    let id = UUID()
    let weight: Int          // Riske katkısı (puan)
    let titleTR: String
    let titleEN: String
    let detailTR: String
    let detailEN: String
    let isPositive: Bool     // true ise "iyi/güven verici" bir işaret

    func title(_ tr: Bool) -> String { tr ? titleTR : titleEN }
    func detail(_ tr: Bool) -> String { tr ? detailTR : detailEN }
}

/// Analiz sonucu.
struct AnalysisResult {
    let score: Int           // 0-100, yüksek = daha riskli
    let level: RiskLevel
    let signals: [Signal]
}

// MARK: - Analiz Motoru / Analysis Engine

enum PhishingAnalyzer {

    /// Sık taklit edilen markalar (typosquatting kontrolü için).
    static let popularBrands = [
        "paypal", "citibank", "apple", "icloud", "amazon", "microsoft",
        "google", "netflix", "instagram", "facebook", "whatsapp",
        "garanti", "akbank", "isbank", "ziraat", "yapikredi", "denizbank",
        "vakifbank", "halkbank", "qnbfinansbank", "teb", "ingbank",
        "turkiye", "edevlet", "ptt", "trendyol", "hepsiburada",
        "binance", "coinbase", "steam"
    ]

    /// Ücretsiz / yüksek riskli üst düzey alan adları.
    static let riskyTLDs = [
        ".zip", ".mov", ".xyz", ".top", ".gq", ".ml", ".cf", ".tk",
        ".club", ".click", ".link", ".country", ".kim", ".work", ".rest"
    ]

    /// URL kısaltma servisleri (gerçek hedefi gizler).
    static let urlShorteners = [
        "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd",
        "buff.ly", "cutt.ly", "rebrand.ly", "shorturl.at"
    ]

    // MARK: URL Analizi

    static func analyzeURL(_ raw: String) -> AnalysisResult {
        var signals: [Signal] = []
        let input = raw.trimmingCharacters(in: .whitespacesAndNewlines)

        guard !input.isEmpty else {
            return AnalysisResult(score: 0, level: .safe, signals: [])
        }

        let lower = input.lowercased()

        // Şemayı normalize et
        var working = lower
        var hasScheme = false
        if working.hasPrefix("https://") { hasScheme = true; working.removeFirst(8) }
        else if working.hasPrefix("http://") { hasScheme = true; working.removeFirst(7) }

        // 1) HTTPS var mı?
        if lower.hasPrefix("https://") {
            signals.append(Signal(weight: -8,
                titleTR: "Güvenli bağlantı (HTTPS)",
                titleEN: "Secure connection (HTTPS)",
                detailTR: "Adres HTTPS ile başlıyor. Bu tek başına güvenli olduğu anlamına gelmez ama iyi bir işarettir.",
                detailEN: "The address starts with HTTPS. Alone this doesn't guarantee safety, but it's a good sign.",
                isPositive: true))
        } else if lower.hasPrefix("http://") {
            signals.append(Signal(weight: 20,
                titleTR: "Şifrelenmemiş bağlantı (HTTP)",
                titleEN: "Unencrypted connection (HTTP)",
                detailTR: "Adres HTTP kullanıyor; girdiğin bilgiler şifrelenmeden iletilebilir. Bankalar HTTP kullanmaz.",
                detailEN: "The address uses HTTP; your data may be sent unencrypted. Banks never use plain HTTP.",
                isPositive: false))
        } else if hasScheme == false {
            signals.append(Signal(weight: 10,
                titleTR: "Şema belirtilmemiş",
                titleEN: "No scheme specified",
                detailTR: "Adreste http/https yok. Tarayıcıya elle yazarken güvenli site göstergelerini kontrol et.",
                detailEN: "No http/https in the address. When typing manually, check for the secure-site indicators.",
                isPositive: false))
        }

        // Host ve yol ayrımı
        let hostPortion = working.split(separator: "/", maxSplits: 1).first.map(String.init) ?? working
        let host = hostPortion.split(separator: "?").first.map(String.init) ?? hostPortion
        let hostNoPort = host.split(separator: ":").first.map(String.init) ?? host

        // 2) IP adresi tabanlı link
        if isIPAddress(hostNoPort) {
            signals.append(Signal(weight: 30,
                titleTR: "Alan adı yerine IP adresi",
                titleEN: "IP address instead of a domain",
                detailTR: "Bağlantı bir alan adı yerine ham IP adresine gidiyor (örn. 192.168.x.x). Meşru bankalar bunu yapmaz.",
                detailEN: "The link points to a raw IP address instead of a domain (e.g. 192.168.x.x). Legitimate banks don't do this.",
                isPositive: false))
        }

        // 3) '@' işareti (gerçek hedefi gizler)
        if host.contains("@") || working.prefix(60).contains("@") {
            signals.append(Signal(weight: 30,
                titleTR: "URL içinde '@' işareti",
                titleEN: "'@' symbol inside the URL",
                detailTR: "'@' işaretinden önceki her şey tarayıcı tarafından yok sayılır; gerçek hedefi gizlemek için kullanılır.",
                detailEN: "Everything before '@' is ignored by the browser; it's used to hide the real destination.",
                isPositive: false))
        }

        // 4) Punycode / IDN homograf saldırısı
        if hostNoPort.contains("xn--") {
            signals.append(Signal(weight: 28,
                titleTR: "Punycode alan adı (harf taklidi)",
                titleEN: "Punycode domain (look-alike letters)",
                detailTR: "'xn--' ile başlayan alan adları, benzer görünen Unicode harflerle markaları taklit edebilir (örn. аpple).",
                detailEN: "'xn--' domains can imitate brands using look-alike Unicode letters (e.g. аpple).",
                isPositive: false))
        }

        // 5) Aşırı alt alan adı (subdomain) sayısı
        let dotCount = hostNoPort.filter { $0 == "." }.count
        if dotCount >= 4 {
            signals.append(Signal(weight: 18,
                titleTR: "Çok sayıda alt alan adı",
                titleEN: "Excessive subdomains",
                detailTR: "Aşırı sayıda nokta/alt alan, gerçek alan adını gizlemek için kullanılabilir (örn. paypal.com.güvenlik.xyz).",
                detailEN: "Too many dots/subdomains can hide the real domain (e.g. paypal.com.secure.xyz).",
                isPositive: false))
        }

        // 6) Marka adı alan adında ama farklı bir kök alanda
        for brand in popularBrands where hostNoPort.contains(brand) {
            let registrable = registrableDomain(hostNoPort)
            if !registrable.hasPrefix(brand + ".") && registrable != brand {
                signals.append(Signal(weight: 32,
                    titleTR: "Marka adı sahte alanda: \"\(brand)\"",
                    titleEN: "Brand name on a fake domain: \"\(brand)\"",
                    detailTR: "\"\(brand)\" adı geçiyor ama asıl alan adı bu markaya ait değil. Bu klasik bir taklit yöntemidir.",
                    detailEN: "The name \"\(brand)\" appears but the registrable domain doesn't belong to that brand. A classic impersonation trick.",
                    isPositive: false))
                break
            }
        }

        // 7) Typosquatting: markaya çok benzeyen ama birebir olmayan
        if let (brand, cand) = typosquatMatch(hostNoPort) {
            signals.append(Signal(weight: 30,
                titleTR: "Yazım hilesi (typosquatting): \"\(cand)\"",
                titleEN: "Typosquatting: \"\(cand)\"",
                detailTR: "\"\(cand)\" alan adı \"\(brand)\" markasına çok benziyor ama aynı değil (örn. paypa1, arnazon).",
                detailEN: "The domain \"\(cand)\" closely resembles \"\(brand)\" but isn't identical (e.g. paypa1, arnazon).",
                isPositive: false))
        }

        // 8) Riskli TLD
        for tld in riskyTLDs where registrableDomain(hostNoPort).hasSuffix(tld) {
            signals.append(Signal(weight: 16,
                titleTR: "Riskli üst düzey alan adı (\(tld))",
                titleEN: "Risky top-level domain (\(tld))",
                detailTR: "\(tld) uzantısı ücretsiz/ucuz olduğu için dolandırıcılar tarafından sık kullanılır.",
                detailEN: "The \(tld) extension is cheap/free and frequently abused by scammers.",
                isPositive: false))
            break
        }

        // 9) URL kısaltıcı
        for s in urlShorteners where hostNoPort == s || hostNoPort.hasSuffix("." + s) {
            signals.append(Signal(weight: 18,
                titleTR: "URL kısaltma servisi",
                titleEN: "URL shortener",
                detailTR: "\(s) gerçek hedefi gizler. Nereye gittiğini göremeden tıklama.",
                detailEN: "\(s) hides the real destination. Don't click without knowing where it leads.",
                isPositive: false))
            break
        }

        // 10) Aşırı uzun URL
        if input.count > 90 {
            signals.append(Signal(weight: 10,
                titleTR: "Aşırı uzun adres",
                titleEN: "Unusually long address",
                detailTR: "Çok uzun URL'ler şüpheli parametreleri veya gerçek hedefi gizleyebilir.",
                detailEN: "Very long URLs can hide suspicious parameters or the real destination.",
                isPositive: false))
        }

        // 11) Tirelerle marka taklidi (secure-paypal-login gibi)
        if hostNoPort.filter({ $0 == "-" }).count >= 2 {
            signals.append(Signal(weight: 12,
                titleTR: "Çok sayıda tire içeren alan adı",
                titleEN: "Domain with many hyphens",
                detailTR: "\"secure-paypal-login\" gibi tireli adlar meşru görünmeye çalışan sahte siteler olabilir.",
                detailEN: "Hyphenated names like \"secure-paypal-login\" are often fake sites posing as legitimate.",
                isPositive: false))
        }

        // 12) Hassas kelime + giriş yolu
        let sensitiveWords = ["login", "signin", "verify", "secure", "account", "update", "confirm", "webscr", "banking", "giris", "dogrula", "guvenlik"]
        let hitWords = sensitiveWords.filter { working.contains($0) }
        if hitWords.count >= 2 {
            signals.append(Signal(weight: 10,
                titleTR: "Yolda hassas kelimeler",
                titleEN: "Sensitive keywords in the path",
                detailTR: "\"" + hitWords.prefix(3).joined(separator: ", ") + "\" gibi kelimeler kimlik bilgisi toplayan sayfalarda sık görülür.",
                detailEN: "Words like \"" + hitWords.prefix(3).joined(separator: ", ") + "\" are common on credential-harvesting pages.",
                isPositive: false))
        }

        return finalize(signals)
    }

    // MARK: E-posta Analizi

    static func analyzeEmail(_ raw: String) -> AnalysisResult {
        var signals: [Signal] = []
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else {
            return AnalysisResult(score: 0, level: .safe, signals: [])
        }
        let lower = text.lowercased()

        // 1) Aciliyet / tehdit dili
        let urgencyTR = ["acil", "hemen", "derhal", "son uyarı", "hesabınız kapat", "hesabınız askı", "24 saat", "48 saat", "süreniz doluyor", "gecikmeden"]
        let urgencyEN = ["urgent", "immediately", "right away", "final warning", "account will be closed", "account suspended", "within 24 hours", "act now", "expires", "verify now"]
        let urgencyHits = (urgencyTR + urgencyEN).filter { lower.contains($0) }
        if !urgencyHits.isEmpty {
            signals.append(Signal(weight: 24,
                titleTR: "Aciliyet / tehdit dili",
                titleEN: "Urgency / threat language",
                detailTR: "Mesaj seni panikle hızlı hareket etmeye itiyor (\"" + urgencyHits.prefix(2).joined(separator: ", ") + "\"). Phishing'in en tipik işaretidir.",
                detailEN: "The message pressures you to act fast (\"" + urgencyHits.prefix(2).joined(separator: ", ") + "\"). A hallmark of phishing.",
                isPositive: false))
        }

        // 2) Kimlik bilgisi / hassas veri isteme
        let credTR = ["şifre", "parola", "kullanıcı adı", "tc kimlik", "kart numarası", "cvv", "güvenlik kodu", "pin", "hesap numarası", "onay kodu", "sms kodu"]
        let credEN = ["password", "username", "card number", "credit card", "cvv", "security code", "social security", "ssn", "account number", "one-time", "otp", "pin"]
        let credHits = (credTR + credEN).filter { lower.contains($0) }
        if !credHits.isEmpty {
            signals.append(Signal(weight: 28,
                titleTR: "Hassas bilgi talebi",
                titleEN: "Request for sensitive information",
                detailTR: "Mesaj \"" + credHits.prefix(3).joined(separator: ", ") + "\" gibi bilgiler istiyor. Bankalar bunları asla e-posta ile istemez.",
                detailEN: "The message asks for \"" + credHits.prefix(3).joined(separator: ", ") + "\". Banks never request these by email.",
                isPositive: false))
        }

        // 3) Genel selamlama (kişiselleştirme yok)
        let genericGreetings = ["dear customer", "dear user", "değerli müşteri", "sayın müşteri", "dear valued", "sayın kullanıcı", "merhaba müşteri"]
        if genericGreetings.contains(where: { lower.contains($0) }) {
            signals.append(Signal(weight: 14,
                titleTR: "Genel selamlama (isim yok)",
                titleEN: "Generic greeting (no name)",
                detailTR: "\"Değerli müşteri\" gibi genel hitaplar kişiselleştirme eksikliğini gösterir. Gerçek bankalar adınla hitap eder.",
                detailEN: "Generic greetings like \"Dear customer\" show a lack of personalization. Real banks address you by name.",
                isPositive: false))
        }

        // 4) Link tıklama çağrısı
        let clickCues = ["click here", "tıkla", "buraya tıkla", "linke tıkla", "hemen giriş yap", "log in here", "verify your account", "hesabını doğrula"]
        if clickCues.contains(where: { lower.contains($0) }) {
            signals.append(Signal(weight: 14,
                titleTR: "\"Buraya tıkla\" türü çağrı",
                titleEN: "\"Click here\"-style call to action",
                detailTR: "Aciliyetle birleşen tıklama çağrıları, seni sahte bir giriş sayfasına yönlendirmeyi hedefler.",
                detailEN: "Click prompts combined with urgency aim to send you to a fake login page.",
                isPositive: false))
        }

        // 5) Metindeki URL'leri çıkar ve en riskliyi analiz et
        let urls = extractURLs(from: text)
        if !urls.isEmpty {
            var worstURL: AnalysisResult?
            var worstRaw = ""
            for u in urls {
                let r = analyzeURL(u)
                if worstURL == nil || r.score > worstURL!.score {
                    worstURL = r; worstRaw = u
                }
            }
            if let w = worstURL, w.score >= 25 {
                signals.append(Signal(weight: min(30, w.score / 2 + 10),
                    titleTR: "Şüpheli bağlantı içeriyor",
                    titleEN: "Contains a suspicious link",
                    detailTR: "Mesajdaki \"\(shorten(worstRaw))\" bağlantısı riskli görünüyor. Bağlantıyı ayrıca URL sekmesinde inceleyebilirsin.",
                    detailEN: "The link \"\(shorten(worstRaw))\" in the message looks risky. Inspect it in the URL tab.",
                    isPositive: false))
            }
        }

        // 6) Görünen link ile gerçek hedef uyuşmazlığı: text (url)
        if let mismatch = displayVsRealMismatch(text) {
            signals.append(Signal(weight: 26,
                titleTR: "Görünen adres ≠ gerçek adres",
                titleEN: "Displayed link ≠ real destination",
                detailTR: "Yazıda \"\(mismatch.0)\" görünüyor ama bağlantı \"\(mismatch.1)\" adresine gidiyor. Klasik gizleme yöntemi.",
                detailEN: "The text shows \"\(mismatch.0)\" but the link goes to \"\(mismatch.1)\". A classic cloaking trick.",
                isPositive: false))
        }

        // 7) Ödül / para tuzağı
        let baitTR = ["kazandınız", "ödül", "hediye", "çekiliş", "bedava", "ücretsiz iphone", "para iadesi", "vergi iadesi"]
        let baitEN = ["you have won", "congratulations", "free gift", "prize", "lottery", "refund", "tax refund", "claim your"]
        if (baitTR + baitEN).contains(where: { lower.contains($0) }) {
            signals.append(Signal(weight: 18,
                titleTR: "Ödül / iade tuzağı",
                titleEN: "Prize / refund bait",
                detailTR: "Beklenmedik ödül, hediye veya iade vaatleri klasik oltalama yemidir.",
                detailEN: "Unexpected prizes, gifts or refunds are classic phishing bait.",
                isPositive: false))
        }

        // 8) Yazım/dilbilgisi düşüklüğü (kaba gösterge: çok sayıda ünlem)
        if text.filter({ $0 == "!" }).count >= 3 {
            signals.append(Signal(weight: 8,
                titleTR: "Aşırı ünlem / abartılı ton",
                titleEN: "Excessive exclamation / hype tone",
                detailTR: "Aşırı noktalama ve abartılı ton profesyonel banka iletişiminde görülmez.",
                detailEN: "Excessive punctuation and hype are absent from professional bank communication.",
                isPositive: false))
        }

        return finalize(signals)
    }

    // MARK: - Yardımcılar / Helpers

    private static func finalize(_ signals: [Signal]) -> AnalysisResult {
        let raw = signals.reduce(0) { $0 + $1.weight }
        let score = max(0, min(100, raw))
        return AnalysisResult(score: score, level: RiskLevel.from(score: score),
                              signals: signals.sorted { abs($0.weight) > abs($1.weight) })
    }

    static func isIPAddress(_ host: String) -> Bool {
        let parts = host.split(separator: ".")
        guard parts.count == 4 else { return false }
        return parts.allSatisfy { Int($0).map { (0...255).contains($0) } ?? false }
    }

    /// Kayıt edilebilir alan adı (kabaca son iki etiket).
    static func registrableDomain(_ host: String) -> String {
        let parts = host.split(separator: ".").map(String.init)
        guard parts.count >= 2 else { return host }
        return parts.suffix(2).joined(separator: ".")
    }

    /// Typosquatting: kayıtlı alanın kökü bir markaya çok yakın mı?
    static func typosquatMatch(_ host: String) -> (brand: String, candidate: String)? {
        let root = registrableDomain(host).split(separator: ".").first.map(String.init) ?? host
        for brand in popularBrands {
            if root == brand { continue } // birebir aynı => bu kontrol değil
            let d = levenshtein(root, brand)
            if (brand.count >= 5 && d == 1) || (brand.count >= 8 && d == 2) {
                // çok kısa köklerde yanlış pozitifi azalt
                if abs(root.count - brand.count) <= 2 {
                    return (brand, root)
                }
            }
        }
        return nil
    }

    static func levenshtein(_ a: String, _ b: String) -> Int {
        let x = Array(a), y = Array(b)
        var d = Array(0...y.count)
        for i in 1...max(x.count, 1) {
            guard i <= x.count else { break }
            var prev = d[0]
            d[0] = i
            for j in 1...y.count {
                let temp = d[j]
                d[j] = min(d[j] + 1, d[j-1] + 1, prev + (x[i-1] == y[j-1] ? 0 : 1))
                prev = temp
            }
        }
        return d[y.count]
    }

    static func extractURLs(from text: String) -> [String] {
        guard let detector = try? NSDataDetector(types: NSTextCheckingResult.CheckingType.link.rawValue) else { return [] }
        let range = NSRange(text.startIndex..., in: text)
        var out: [String] = []
        detector.enumerateMatches(in: text, options: [], range: range) { match, _, _ in
            if let url = match?.url { out.append(url.absoluteString) }
        }
        // Şemasız www.* için basit ek yakalama
        for token in text.split(whereSeparator: { " \n\t()<>\"'".contains($0) }) {
            let t = String(token)
            if t.lowercased().hasPrefix("www."), !out.contains(where: { $0.contains(t) }) {
                out.append(t)
            }
        }
        return out
    }

    /// "görünen metin (gerçekurl)" veya markdown [text](url) uyuşmazlığı.
    static func displayVsRealMismatch(_ text: String) -> (String, String)? {
        // Markdown biçimi: [Görünen](http://gercek)
        if let r = text.range(of: #"\[([^\]]+)\]\((https?://[^\)]+)\)"#, options: .regularExpression) {
            let match = String(text[r])
            if let disp = match.firstCapture(#"\[([^\]]+)\]"#),
               let real = match.firstCapture(#"\((https?://[^\)]+)\)"#) {
                let dHost = hostOf(disp)
                let rHost = hostOf(real)
                if let dh = dHost, let rh = rHost, registrableDomain(dh) != registrableDomain(rh) {
                    return (dh, rh)
                }
            }
        }
        return nil
    }

    static func hostOf(_ s: String) -> String? {
        var t = s.lowercased().trimmingCharacters(in: .whitespaces)
        if let scheme = ["https://", "http://"].first(where: { t.hasPrefix($0) }) {
            t.removeFirst(scheme.count)
        }
        if t.contains(".") {
            return t.split(whereSeparator: { "/ ?".contains($0) }).first.map(String.init)
        }
        return nil
    }

    static func shorten(_ s: String, _ max: Int = 48) -> String {
        s.count <= max ? s : String(s.prefix(max)) + "…"
    }
}

private extension String {
    func firstCapture(_ pattern: String) -> String? {
        guard let re = try? NSRegularExpression(pattern: pattern) else { return nil }
        let range = NSRange(startIndex..., in: self)
        guard let m = re.firstMatch(in: self, range: range), m.numberOfRanges > 1,
              let r = Range(m.range(at: 1), in: self) else { return nil }
        return String(self[r])
    }
}
