//
//  Localization.swift
//  PhishGuard
//
//  Basit iki dilli metin yönetimi (TR/EN).
//

import SwiftUI

enum AppLang: String, CaseIterable {
    case tr, en
    var flag: String { self == .tr ? "🇹🇷" : "🇬🇧" }
    var label: String { self == .tr ? "Türkçe" : "English" }
}

/// Uygulama genelinde paylaşılan dil durumu.
final class AppState: ObservableObject {
    @Published var lang: AppLang = .tr
    var isTR: Bool { lang == .tr }

    func t(_ tr: String, _ en: String) -> String { isTR ? tr : en }
}
