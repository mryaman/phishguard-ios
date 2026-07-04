//
//  ContentView.swift
//  PhishGuard
//
//  Ana arayüz: URL analizi, E-posta analizi ve Hakkında sekmeleri.
//

import SwiftUI

struct ContentView: View {
    @StateObject private var app = AppState()

    var body: some View {
        TabView {
            URLScannerView()
                .tabItem { Label(app.t("URL", "URL"), systemImage: "link") }
            EmailScannerView()
                .tabItem { Label(app.t("E-posta", "Email"), systemImage: "envelope") }
            AboutView()
                .tabItem { Label(app.t("Hakkında", "About"), systemImage: "info.circle") }
        }
        .environmentObject(app)
        .tint(.accentColor)
    }
}

// MARK: - Dil değiştirici üst bar

struct LangToolbar: ToolbarContent {
    @EnvironmentObject var app: AppState
    var body: some ToolbarContent {
        ToolbarItem(placement: .topBarTrailing) {
            Menu {
                ForEach(AppLang.allCases, id: \.self) { l in
                    Button {
                        app.lang = l
                    } label: {
                        Label("\(l.flag) \(l.label)", systemImage: app.lang == l ? "checkmark" : "")
                    }
                }
            } label: {
                Text(app.lang.flag).font(.title3)
            }
        }
    }
}

// MARK: - URL Tarayıcı

struct URLScannerView: View {
    @EnvironmentObject var app: AppState
    @State private var input = ""
    @State private var result: AnalysisResult?

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Text(app.t("Bir bağlantıyı yapıştır, güvenli mi analiz edelim.",
                               "Paste a link and let's analyze whether it's safe."))
                        .font(.subheadline).foregroundStyle(.secondary)

                    TextField("https://...", text: $input, axis: .vertical)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .lineLimit(1...3)
                        .padding(12)
                        .background(Color(.secondarySystemBackground))
                        .clipShape(RoundedRectangle(cornerRadius: 12))

                    HStack {
                        Button {
                            result = PhishingAnalyzer.analyzeURL(input)
                            hideKeyboard()
                        } label: {
                            Label(app.t("Analiz Et", "Analyze"), systemImage: "magnifyingglass")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(input.trimmingCharacters(in: .whitespaces).isEmpty)

                        Button {
                            input = ""; result = nil
                        } label: {
                            Image(systemName: "trash")
                        }
                        .buttonStyle(.bordered)
                    }

                    // Örnek girdiler
                    ExampleChips(examples: [
                        "https://www.paypal.com/signin",
                        "http://paypa1-secure-login.xyz/verify",
                        "http://192.168.10.5/citibank/login"
                    ]) { input = $0; result = PhishingAnalyzer.analyzeURL($0) }

                    if let r = result {
                        ResultCard(result: r)
                    }
                }
                .padding()
            }
            .navigationTitle("PhishGuard")
            .toolbar { LangToolbar() }
        }
    }
}

// MARK: - E-posta Tarayıcı

struct EmailScannerView: View {
    @EnvironmentObject var app: AppState
    @State private var input = ""
    @State private var result: AnalysisResult?

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Text(app.t("Şüpheli bir e-postanın metnini yapıştır.",
                               "Paste the text of a suspicious email."))
                        .font(.subheadline).foregroundStyle(.secondary)

                    TextField(app.t("E-posta metni...", "Email text..."), text: $input, axis: .vertical)
                        .lineLimit(6...12)
                        .padding(12)
                        .background(Color(.secondarySystemBackground))
                        .clipShape(RoundedRectangle(cornerRadius: 12))

                    HStack {
                        Button {
                            result = PhishingAnalyzer.analyzeEmail(input)
                            hideKeyboard()
                        } label: {
                            Label(app.t("Analiz Et", "Analyze"), systemImage: "magnifyingglass")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(input.trimmingCharacters(in: .whitespaces).isEmpty)

                        Button { input = ""; result = nil } label: { Image(systemName: "trash") }
                            .buttonStyle(.bordered)
                    }

                    Button {
                        input = app.t(sampleEmailTR, sampleEmailEN)
                        result = PhishingAnalyzer.analyzeEmail(input)
                    } label: {
                        Label(app.t("Örnek phishing e-postası dene", "Try a sample phishing email"),
                              systemImage: "text.badge.plus")
                            .font(.footnote)
                    }

                    if let r = result {
                        ResultCard(result: r)
                    }
                }
                .padding()
            }
            .navigationTitle(app.t("E-posta Analizi", "Email Analysis"))
            .toolbar { LangToolbar() }
        }
    }

    private var sampleEmailTR = """
    Sayın Müşteri,

    Hesabınızda olağandışı bir hareket tespit edildi. Hesabınız 24 saat içinde \
    ASKIYA ALINACAKTIR! Kapatılmayı önlemek için hemen aşağıdaki bağlantıdan \
    kimliğinizi doğrulayın ve şifrenizi girin:

    http://guvenli-garanti-dogrulama.xyz/login

    Teşekkürler, Güvenlik Ekibi
    """

    private var sampleEmailEN = """
    Dear Customer,

    Unusual activity was detected on your account. Your account will be \
    SUSPENDED within 24 hours! To avoid closure, verify your identity and \
    enter your password immediately via the link below:

    http://secure-citibank-verify.xyz/login

    Thanks, Security Team
    """
}

// MARK: - Sonuç Kartı

struct ResultCard: View {
    @EnvironmentObject var app: AppState
    let result: AnalysisResult

    var color: Color {
        switch result.level {
        case .safe: return .green
        case .suspicious: return .orange
        case .dangerous: return .red
        }
    }
    var levelText: String {
        switch result.level {
        case .safe: return app.t("Güvenli görünüyor", "Looks safe")
        case .suspicious: return app.t("Şüpheli", "Suspicious")
        case .dangerous: return app.t("Tehlikeli", "Dangerous")
        }
    }
    var icon: String {
        switch result.level {
        case .safe: return "checkmark.shield.fill"
        case .suspicious: return "exclamationmark.triangle.fill"
        case .dangerous: return "xmark.octagon.fill"
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                Image(systemName: icon).font(.system(size: 34)).foregroundStyle(color)
                VStack(alignment: .leading) {
                    Text(levelText).font(.title3.bold()).foregroundStyle(color)
                    Text(app.t("Risk puanı: \(result.score)/100", "Risk score: \(result.score)/100"))
                        .font(.subheadline).foregroundStyle(.secondary)
                }
                Spacer()
            }

            ProgressView(value: Double(result.score), total: 100)
                .tint(color)

            if result.signals.isEmpty {
                Text(app.t("Belirgin bir phishing işareti bulunamadı. Yine de dikkatli ol.",
                           "No obvious phishing signals found. Stay cautious anyway."))
                    .font(.footnote).foregroundStyle(.secondary)
            } else {
                Text(app.t("Tespit edilen işaretler", "Detected signals"))
                    .font(.headline)
                ForEach(result.signals) { s in
                    SignalRow(signal: s)
                }
            }

            DisclaimerView()
        }
        .padding()
        .background(Color(.secondarySystemBackground))
        .clipShape(RoundedRectangle(cornerRadius: 16))
    }
}

struct SignalRow: View {
    @EnvironmentObject var app: AppState
    let signal: Signal
    @State private var expanded = false

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: signal.isPositive ? "checkmark.circle.fill" : "exclamationmark.circle.fill")
                    .foregroundStyle(signal.isPositive ? .green : .orange)
                VStack(alignment: .leading, spacing: 2) {
                    Text(signal.title(app.isTR)).font(.subheadline.weight(.semibold))
                    if expanded {
                        Text(signal.detail(app.isTR))
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                }
                Spacer()
                Image(systemName: expanded ? "chevron.up" : "chevron.down")
                    .font(.caption).foregroundStyle(.tertiary)
            }
        }
        .contentShape(Rectangle())
        .onTapGesture { withAnimation(.easeInOut(duration: 0.15)) { expanded.toggle() } }
        .padding(.vertical, 4)
        Divider()
    }
}

struct DisclaimerView: View {
    @EnvironmentObject var app: AppState
    var body: some View {
        Text(app.t("⚠️ Bu araç eğitim amaçlıdır ve kesin bir güvenlik garantisi vermez. Şüpheli durumda bankana resmi kanaldan ulaş.",
                   "⚠️ This tool is for education and does not guarantee safety. When in doubt, contact your bank through official channels."))
            .font(.caption2).foregroundStyle(.secondary)
            .padding(.top, 4)
    }
}

// MARK: - Örnek çipleri

struct ExampleChips: View {
    @EnvironmentObject var app: AppState
    let examples: [String]
    let onTap: (String) -> Void
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(app.t("Örnekler:", "Examples:")).font(.caption).foregroundStyle(.secondary)
            ScrollView(.horizontal, showsIndicators: false) {
                HStack {
                    ForEach(examples, id: \.self) { ex in
                        Button { onTap(ex) } label: {
                            Text(PhishingAnalyzer.shorten(ex, 28))
                                .font(.caption).lineLimit(1)
                                .padding(.horizontal, 10).padding(.vertical, 6)
                                .background(Color(.tertiarySystemBackground))
                                .clipShape(Capsule())
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
    }
}

// MARK: - Hakkında

struct AboutView: View {
    @EnvironmentObject var app: AppState
    var body: some View {
        NavigationStack {
            List {
                Section {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("PhishGuard").font(.largeTitle.bold())
                        Text(app.t("Oltalama (phishing) saldırılarını tanımana yardımcı olan eğitici bir güvenlik aracı.",
                                   "An educational security tool that helps you recognize phishing attacks."))
                            .foregroundStyle(.secondary)
                    }
                }
                Section(app.t("Nasıl çalışır?", "How it works")) {
                    aboutRow("link", app.t("URL analizi", "URL analysis"),
                             app.t("HTTPS, IP tabanlı link, @ hilesi, punycode, typosquatting ve riskli uzantıları kontrol eder.",
                                   "Checks HTTPS, IP links, @ tricks, punycode, typosquatting and risky TLDs."))
                    aboutRow("envelope", app.t("E-posta analizi", "Email analysis"),
                             app.t("Aciliyet dili, bilgi talebi, genel selamlama ve şüpheli bağlantıları arar.",
                                   "Looks for urgency language, info requests, generic greetings and suspicious links."))
                }
                Section(app.t("Phishing'e karşı altın kurallar", "Golden rules against phishing")) {
                    ForEach(app.isTR ? rulesTR : rulesEN, id: \.self) { r in
                        Label(r, systemImage: "checkmark.shield")
                            .font(.subheadline)
                    }
                }
                Section {
                    Text(app.t("Kaynak: Alsayed & Bilgrami (2017), E-Banking Security, IJETAE. Bu uygulama makaledeki karşı önlemlerden esinlenerek eğitim amaçlı geliştirilmiştir.",
                               "Source: Alsayed & Bilgrami (2017), E-Banking Security, IJETAE. Built for education, inspired by the paper's countermeasures."))
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            .navigationTitle(app.t("Hakkında", "About"))
            .toolbar { LangToolbar() }
        }
    }

    private func aboutRow(_ icon: String, _ title: String, _ detail: String) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: icon).frame(width: 24).foregroundStyle(.accent)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.subheadline.weight(.semibold))
                Text(detail).font(.footnote).foregroundStyle(.secondary)
            }
        }
    }

    private let rulesTR = [
        "Bankalar asla e-posta ile şifre/PIN istemez.",
        "Adrese elle, tarayıcıya yazarak gir.",
        "Aciliyet ve tehdit dili en büyük uyarı işaretidir.",
        "Bağlantının gerçek hedefini tıklamadan kontrol et.",
        "İki faktörlü kimlik doğrulamayı (2FA) aç."
    ]
    private let rulesEN = [
        "Banks never ask for your password/PIN by email.",
        "Type the address into the browser yourself.",
        "Urgency and threats are the biggest red flag.",
        "Check a link's real destination before clicking.",
        "Enable two-factor authentication (2FA)."
    ]
}

// MARK: - Klavye yardımcı

#if canImport(UIKit)
extension View {
    func hideKeyboard() {
        UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
    }
}
#endif

#Preview {
    ContentView()
}
