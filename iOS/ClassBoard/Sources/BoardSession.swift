// 学校会话和本地配对共用地址模型。凭据仅保存到本机钥匙串，通知偏好使用不可逆摘要。
import Foundation
import Security
import CryptoKit

enum BoardLanguage: String {
    case system, chinese, english

    static let storageKey = "appearance.language"
    static let englishBundle = Bundle.main.path(forResource: "en", ofType: "lproj").flatMap { Bundle(path: $0) }

    var resourceCode: String {
        switch self {
        case .system:
            let preferred = Bundle.main.preferredLocalizations.first ?? Locale.preferredLanguages.first
            return preferred?.lowercased().hasPrefix("zh") == true ? "zh-Hans" : "en"
        case .chinese: return "zh-Hans"
        case .english: return "en"
        }
    }
}

func boardString(_ key: String, _ arguments: CVarArg...) -> String {
    let preference = UserDefaults.standard.string(forKey: BoardLanguage.storageKey)
    let code = (preference.flatMap { BoardLanguage(rawValue: $0) } ?? .system).resourceCode
    let english = code == "en" ? BoardLanguage.englishBundle : nil
    let text = english?.localizedString(forKey: key, value: key, table: nil) ?? key
    return arguments.isEmpty ? text : String(format: text, locale: Locale(identifier: code), arguments: arguments)
}

struct BoardError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
    init(_ message: String) { self.message = message }
}

struct Connection: Codable {
    // 同一教室可由多个账号使用。摘要隔离提示进度，避免把会话令牌写进偏好设置。
    var inboxKey: String {
        let identity = base.absoluteString + "|" + token
        return "classboard.inbox.latest." + Data(SHA256.hash(data: Data(identity.utf8))).base64EncodedString()
    }
    var stillAuthorized: Bool {
        StoredBoard.load().rooms.contains { $0.base == base && $0.token == token }
    }
    var base: URL
    var pin: String
    var token: String
    var name: String? = nil
    var alias: String? = nil
    var roomId: String? {
        guard base.scheme == "https", base.path.hasPrefix("/b/") else { return nil }
        let id = String(base.path.dropFirst(3))
        return id.isEmpty ? nil : id
    }
    var serverOrigin: URL? {
        guard base.scheme == "https", let host = base.host else { return nil }
        var origin = URLComponents()
        origin.scheme = "https"
        origin.host = host
        origin.port = base.port
        return origin.url
    }

    var label: String {
        let baseName = alias ?? name ?? roomId ?? boardString("未命名班级")
        if let id = roomId, baseName != id, !baseName.hasSuffix("（\(id)）") {
            return "\(baseName)（\(id)）"
        }
        return baseName
    }

    static func parse(_ address: String, pin input: String) throws -> Self {
        let trimmed = address.trimmingCharacters(in: .whitespacesAndNewlines)
        let text = trimmed.contains("://") ? trimmed : "http://" + trimmed
        if var remote = URLComponents(string: text), remote.scheme == "https",
           let host = remote.host, remote.user == nil, remote.password == nil, remote.query == nil,
           (1...65535).contains(remote.port ?? 443),
           host.split(separator: ".").count == 4, host.split(separator: ".").allSatisfy({ UInt8($0) != nil }),
           (remote.path.isEmpty || remote.path == "/" || remote.path.range(of: "^/b/[a-z0-9][a-z0-9-]{0,30}/?$", options: .regularExpression) != nil) {
            remote.fragment = nil
            if remote.port == 443 { remote.port = nil }
            if remote.path.hasSuffix("/") { remote.path.removeLast() }
            guard let url = remote.url else { throw BoardError(boardString("服务器地址无效。")) }
            return Self(base: url, pin: "", token: "")
        }
        guard let parts = URLComponents(string: text), parts.scheme == "http",
              let host = parts.host, parts.port == nil || parts.port == 18765,
              parts.user == nil, parts.password == nil, parts.query == nil,
              parts.path.isEmpty || parts.path == "/" else {
            throw BoardError(boardString("请填写白板电脑显示的完整地址。"))
        }
        let fields = host.split(separator: ".", omittingEmptySubsequences: false)
        let octets = fields.compactMap { part -> UInt8? in
            guard !part.isEmpty, part.count <= 3, part.utf8.allSatisfy({ (48...57).contains($0) }) else { return nil }
            return UInt8(part)
        }
        guard fields.count == 4, octets.count == 4 else { throw BoardError(boardString("请使用电脑上显示的 IPv4 地址。")) }
        let a = octets[0], b = octets[1]
        guard a == 10 || (a == 172 && (16...31).contains(b)) || (a == 192 && b == 168)
                || (a == 169 && b == 254) || (a == 100 && (64...127).contains(b)) else {
            throw BoardError(boardString("请使用白板的局域网地址或 Tailscale 异地地址。"))
        }
        let pin = input.isEmpty ? parts.fragment ?? "" : input
        guard pin.utf8.count == 8, pin.utf8.allSatisfy({ (48...57).contains($0) }) else {
            throw BoardError(boardString("请输入电脑上的 8 位配对码。"))
        }
        let ip = octets.map { String($0) }.joined(separator: ".")
        guard let base = URL(string: "http://\(ip):18765") else { throw BoardError(boardString("地址无效。")) }
        return Self(base: base, pin: pin, token: "")
    }
}

struct RoomList: Codable {
    var rooms: [Connection] = []
    var removed: Set<URL> = []
    var aliases: [String: String] = [:]
}
enum StoredBoard {
    static var query: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: Bundle.main.bundleIdentifier ?? "ClassBoard",
         kSecAttrAccount as String: "paired-board"]
    }
    // 独立保存无教室账号。凭据绑定服务器，避免设置还原后将令牌发往其他学校。
    private static var accountQuery: [String: Any] {
        var account = query
        account[kSecAttrAccount as String] = "school-session"
        return account
    }
    static func accountToken(origin: URL) -> String? {
        var request = accountQuery
        request[kSecReturnData as String] = true
        var item: CFTypeRef?
        guard SecItemCopyMatching(request as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data,
              let record = try? JSONDecoder().decode([String: String].self, from: data),
              record["origin"] == origin.absoluteString else { return nil }
        return record["token"]
    }
    static func saveAccount(origin: URL, token: String) -> Bool {
        guard let data = try? JSONEncoder().encode(["origin": origin.absoluteString, "token": token]) else { return false }
        let values: [String: Any] = [kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
        let status = SecItemUpdate(accountQuery as CFDictionary, values as CFDictionary)
        if status == errSecItemNotFound {
            return SecItemAdd(accountQuery.merging(values) { _, value in value } as CFDictionary, nil) == errSecSuccess
        }
        return status == errSecSuccess
    }
    static func deleteAccount() {
        SecItemDelete(accountQuery as CFDictionary)
    }
    static func load() -> RoomList {
        var q = query
        q[kSecReturnData as String] = true
        var item: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data else { return RoomList() }
        if let list = try? JSONDecoder().decode(RoomList.self, from: data) { return list }
        if let rooms = try? JSONDecoder().decode([Connection].self, from: data) { return RoomList(rooms: rooms) }
        if let old = try? JSONDecoder().decode(Connection.self, from: data) { return RoomList(rooms: [old]) }
        return RoomList()
    }
    static func save(_ connection: [Connection], removed: Set<URL>, aliases: [String: String]) -> Bool {
        guard let data = try? JSONEncoder().encode(RoomList(rooms: connection, removed: removed, aliases: aliases)) else { return false }
        let values: [String: Any] = [kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
        let result = SecItemUpdate(query as CFDictionary, values as CFDictionary)
        if result == errSecItemNotFound {
            return SecItemAdd(query.merging(values) { _, value in value } as CFDictionary, nil) == errSecSuccess
        }
        return result == errSecSuccess
    }
    // 升级旧版钥匙串条目的访问级别，使锁屏状态下后台刷新也能读取学校令牌。
    static func migrateAccessibilityIfNeeded() {
        let values: [String: Any] = [kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
        _ = SecItemUpdate(query as CFDictionary, values as CFDictionary)
    }
    static func clear() { SecItemDelete(query as CFDictionary) }
}
