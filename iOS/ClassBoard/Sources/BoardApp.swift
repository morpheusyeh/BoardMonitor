// 原生教师端将学校会话、白板直连和用户界面分开管理。异步回调需保留发起操作时的教室身份。
import SwiftUI
import Network
import AppIntents
import Combine
import Security
import CryptoKit
import CoreTransferable
import PhotosUI
import Photos
import ImageIO
import UniformTypeIdentifiers
import UIKit
import AVFoundation
import VideoToolbox
import CoreVideo
import CoreImage
import AudioToolbox
import CoreHaptics
import Speech
import WebRTC
import BackgroundTasks
import UserNotifications

private struct TransferReplyError: LocalizedError {
    let code: Int
    let reply: String
    var errorDescription: String? {
        if code == 415 { return boardString("白板不支持该媒体格式。") }
        if reply == "upload-expired" { return boardString("续传已过期，请重新发送。") }
        if reply == "upload-changed" { return boardString("白板展示已改变，请重新发送。") }
        if reply == "quiet" { return boardString("教室处于免打扰时段。") }
        return boardString("白板未能完成操作，请重试。")
    }
    var retryable: Bool { code == 408 || code == 503 || (code == 409 && reply == "changed") }
}

enum PreviewFailure: Error {
    case denied
    case invalidFrame
}

enum PreviewFrame {
    case patch(UIImage, CGPoint, String)
    case image(UIImage, hash: String?)
    case unchanged
    case idle
    case stopped
}

final class NoRedirect: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

@MainActor final class LocalBoardRoute {
    static let revisionBase = 1_000_000_000
    let id: String
    let key: SymmetricKey
    let expires: TimeInterval
    let account: String
    var address: URL?
    var sequence = 0

    init(id: String, key: Data, account: String) {
        self.id = id
        self.account = account
        self.key = SymmetricKey(data: key)
        expires = ProcessInfo.processInfo.systemUptime + 23
    }

    static func hex(_ data: some Sequence<UInt8>) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    func exchange(using session: URLSession, address: URL, action: String, body: Data,
                  revision: Int?, timeout: TimeInterval) async throws -> (Data, Int) {
        sequence += 1
        let serial = sequence
        let prefix = "request|\(id)|\(serial)|\(action)|\(revision ?? -1)|"
        let authentication = HMAC<SHA256>.authenticationCode(
            for: Data((prefix + Self.hex(SHA256.hash(data: body))).utf8), using: key
        )
        var request = URLRequest(url: address.appendingPathComponent("api").appendingPathComponent(action),
                                 cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: timeout)
        request.httpMethod = "POST"
        request.httpBody = body
        request.allowsCellularAccess = false
        request.setValue("1", forHTTPHeaderField: "X-Board-Client")
        request.setValue(id, forHTTPHeaderField: "X-Lan-Grant")
        request.setValue(String(serial), forHTTPHeaderField: "X-Lan-Sequence")
        request.setValue(Self.hex(authentication), forHTTPHeaderField: "X-Lan-Mac")
        if let revision { request.setValue(String(revision), forHTTPHeaderField: "X-Board-Revision") }
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse,
              let proof = http.value(forHTTPHeaderField: "X-Lan-Mac"),
              let signature = Self.decodeHex(proof), signature.count == 32 else {
            throw BoardError(boardString("局域网连接已失效。请重试。"))
        }
        let signed = "response|\(id)|\(serial)|\(http.statusCode)|" + Self.hex(SHA256.hash(data: data))
        guard HMAC<SHA256>.isValidAuthenticationCode(signature, authenticating: Data(signed.utf8), using: key) else {
            throw BoardError(boardString("局域网连接已失效。请重试。"))
        }
        return (data, http.statusCode)
    }

    static func decodeHex(_ text: String) -> Data? {
        let characters = Array(text.utf8)
        guard characters.count.isMultiple(of: 2) else { return nil }
        var bytes = Data()
        for index in stride(from: 0, to: characters.count, by: 2) {
            let pair = String(decoding: characters[index..<index+2], as: UTF8.self)
            guard let byte = UInt8(pair, radix: 16) else { return nil }
            bytes.append(byte)
        }
        return bytes
    }
}

// 直连运动帧由系统视频解码器处理。只接受完整的参数集和有界画布，断链后不沿用旧参考图。
private actor PreviewVideo {
    private var decoder: VTDecompressionSession?
    private var format: CMVideoFormatDescription?
    private lazy var context = CIContext(options: [.cacheIntermediates: false])
    private final class Output: @unchecked Sendable { var image: CVPixelBuffer? }

    deinit {
        if let decoder { VTDecompressionSessionInvalidate(decoder) }
    }

    func decode(_ frame: Data) throws -> UIImage {
        let width = Int(frame[14]) | Int(frame[15]) << 8
        let height = Int(frame[16]) | Int(frame[17]) << 8
        guard (2...1920).contains(width), (2...1920).contains(height),
              width.isMultiple(of: 2), height.isMultiple(of: 2) else { throw PreviewFailure.invalidFrame }
        // Annex B 起始码转换为 VideoToolbox 所需的大端长度。保留同一帧的全部切片。
        let bytes = Array(frame.dropFirst(18))
        var units: [(Int, Int)] = []
        var i = 0
        while i + 3 < bytes.count {
            if bytes[i] == 0, bytes[i+1] == 0 {
                let n = bytes[i+2] == 1 ? 3 : (i+4 < bytes.count && bytes[i+2] == 0 && bytes[i+3] == 1 ? 4 : 0)
                if n > 0 {
                    units.append((i, i+n))
                    guard units.count < 1024 else { throw PreviewFailure.invalidFrame }
                    i += n
                    continue
                }
            }
            i += 1
        }
        var sps = [UInt8](), pps = [UInt8](), sample = Data()
        var startsWithIDR = false
        for (j, unit) in units.enumerated() {
            let end = j+1 < units.count ? units[j+1].0 : bytes.count
            guard end > unit.1 else { throw PreviewFailure.invalidFrame }
            let nal = bytes[unit.1..<end]
            switch bytes[unit.1] & 31 {
            case 7: sps = Array(nal)
            case 8: pps = Array(nal)
            case 1, 5:
                if sample.isEmpty { startsWithIDR = (bytes[unit.1] & 31) == 5 }
                var length = UInt32(nal.count).bigEndian
                withUnsafeBytes(of: &length) { sample.append(contentsOf: $0) }
                sample.append(contentsOf: nal)
            default: continue
            }
        }
        // 流中收到新参数集或分辨率变化的关键帧时重建 VideoToolbox 会话，避免永久关闭视频。
        if let existing = decoder, let currentFormat = format {
            let dims = CMVideoFormatDescriptionGetDimensions(currentFormat)
            if (Int(dims.width) != width || Int(dims.height) != height) && startsWithIDR && !sps.isEmpty && !pps.isEmpty {
                VTDecompressionSessionInvalidate(existing)
                decoder = nil
                format = nil
            }
        }
        if decoder == nil {
            guard startsWithIDR, !sps.isEmpty, !pps.isEmpty else { throw PreviewFailure.invalidFrame }
            let result = sps.withUnsafeBufferPointer { a in
                pps.withUnsafeBufferPointer { b in
                    let pointers = [a.baseAddress!, b.baseAddress!]
                    let sizes = [a.count, b.count]
                    return CMVideoFormatDescriptionCreateFromH264ParameterSets(allocator: kCFAllocatorDefault,
                        parameterSetCount: 2, parameterSetPointers: pointers, parameterSetSizes: sizes,
                        nalUnitHeaderLength: 4, formatDescriptionOut: &format)
                }
            }
            guard result == noErr, let format else { throw PreviewFailure.invalidFrame }
            let dims = CMVideoFormatDescriptionGetDimensions(format)
            guard Int(dims.width) == width, Int(dims.height) == height,
                  VTDecompressionSessionCreate(allocator: nil, formatDescription: format, decoderSpecification: nil,
                    // 白板 NV12 使用视频范围。明确请求 420v，防止黑位 16 被当成全范围灰色。
                    imageBufferAttributes: [kCVPixelBufferPixelFormatTypeKey:
                        kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange] as CFDictionary,
                    outputCallback: nil, decompressionSessionOut: &decoder) == noErr
            else { throw PreviewFailure.invalidFrame }
        }
        var block: CMBlockBuffer?
        guard let decoder, let format, !sample.isEmpty,
              Int(CMVideoFormatDescriptionGetDimensions(format).width) == width,
              Int(CMVideoFormatDescriptionGetDimensions(format).height) == height,
              CMBlockBufferCreateWithMemoryBlock(allocator: nil, memoryBlock: nil, blockLength: sample.count,
                blockAllocator: kCFAllocatorDefault, customBlockSource: nil, offsetToData: 0, dataLength: sample.count,
                flags: 0, blockBufferOut: &block) == noErr, let block else { throw PreviewFailure.invalidFrame }
        let copied = sample.withUnsafeBytes { (ptr: UnsafeRawBufferPointer) in
            CMBlockBufferReplaceDataBytes(with: ptr.baseAddress!, blockBuffer: block, offsetIntoDestination: 0, dataLength: ptr.count)
        }
        var buffer: CMSampleBuffer?
        var size = sample.count
        guard copied == noErr, CMSampleBufferCreateReady(allocator: nil, dataBuffer: block, formatDescription: format,
              sampleCount: 1, sampleTimingEntryCount: 0, sampleTimingArray: nil, sampleSizeEntryCount: 1,
              sampleSizeArray: &size, sampleBufferOut: &buffer) == noErr, let buffer else { throw PreviewFailure.invalidFrame }
        let output = Output()
        // 不启用异步解码和时间重排，单个调用只接收当前帧。
        let status = VTDecompressionSessionDecodeFrame(decoder, sampleBuffer: buffer, flags: [], infoFlagsOut: nil) {
            status, _, image, _, _ in if status == noErr { output.image = image }
        }
        guard status == noErr, let pixels = output.image, CVPixelBufferGetWidth(pixels) >= width,
              CVPixelBufferGetHeight(pixels) >= height else { throw PreviewFailure.invalidFrame }
        // 与白板的 BT.601 系数和桌面 sRGB 一致，不按高清分辨率推断为 BT.709。
        CVBufferSetAttachment(pixels, kCVImageBufferYCbCrMatrixKey,
                              kCVImageBufferYCbCrMatrix_ITU_R_601_4, .shouldPropagate)
        guard let space = CGColorSpace(name: CGColorSpace.sRGB),
              let image = context.createCGImage(CIImage(cvPixelBuffer: pixels, options: [.colorSpace: space]),
                from: CGRect(x: 0, y: 0, width: width, height: height), format: .RGBA8, colorSpace: space)
        else { throw PreviewFailure.invalidFrame }
        return UIImage(cgImage: image)
    }
}

// 每个画布管理自己的直连订阅。只发送学校下发的短时签名，换网、换班或取消均丢弃旧帧。
@MainActor final class LanPreview {
    private var wire: NWConnection?
    private var owner: LocalBoardRoute?
    private var expected = ""
    private var serial = 0
    private var index = 0
    private var last: TimeInterval = 0
    private var retry: TimeInterval = 0
    var active: Bool { wire != nil }
    func matches(_ route: LocalBoardRoute?) -> Bool {
        guard let route else { return false }
        return route === owner && route.expires > ProcessInfo.processInfo.systemUptime
    }
    private var videoEnabled = true
    // 多个画布共用学校预览连接。视频参考链只能交给发起订阅的画布。
    private var identity = UUID()
    var relayID: UUID? { videoEnabled ? identity : nil }
    weak var relay: URLSessionWebSocketTask?
    func leaveRelay() {
        if relay != nil { relay = nil; identity = UUID(); finishVideo() }
    }
    private var video: PreviewVideo?
    private var sampled: TimeInterval = 0
    private var byteCount = 0
    private var rate = "", format = ""
    var metric: String { active ? " · LAN " + format + rate : "" }
    func close() {
        wire?.cancel()
        wire = nil
        owner = nil
        relay = nil
        identity = UUID()
        finishVideo()
    }
    func image(_ data: Data) async throws -> UIImage {
        guard videoEnabled, wire != nil || relay != nil else { throw PreviewFailure.invalidFrame }
        let session = identity
        // 解码、颜色转换都由串行 actor 处理。离开画布或切换订阅后不得提交旧图。
        let current = video ?? PreviewVideo()
        video = current
        do {
            let result = try await current.decode(data)
            try Task.checkCancellation()
            guard identity == session, video === current else { throw CancellationError() }
            return result
        } catch {
            if !Task.isCancelled, identity == session, video === current { videoEnabled = false; close() }
            throw CancellationError()
        }
    }
    func finishVideo() { video = nil }

    private func read(_ socket: NWConnection, _ size: Int) async throws -> Data {
        var bytes = Data()
        while bytes.count < size {
            let remaining = size - bytes.count
            let part: Data = try await withCheckedThrowingContinuation { continuation in
                socket.receive(minimumIncompleteLength: remaining, maximumLength: remaining) { data, _, _, error in
                    if let error { continuation.resume(throwing: error) }
                    else if let data, !data.isEmpty { continuation.resume(returning: data) }
                    else { continuation.resume(throwing: URLError(.networkConnectionLost)) }
                }
            }
            bytes.append(part)
        }
        return bytes
    }

    func next(_ grant: LocalBoardRoute, control: Bool, request: String) async throws -> Data? {
        let command = (videoEnabled ? (control ? "D" : "V") : (control ? "C" : "S")) + request
        let now = ProcessInfo.processInfo.systemUptime
        guard now >= retry, let host = grant.address?.host else { return nil }
        if owner !== grant || expected != command || now - last > 1.2 { close() }
        let opening = wire == nil
        let hello = Data("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: board-frame1\r\n\r\n".utf8)
        var packet = Data([65])
        if opening {
            let params = NWParameters.tcp
            params.prohibitedInterfaceTypes = [.cellular]
            let socket = NWConnection(host: NWEndpoint.Host(host), port: 18765, using: params)
            socket.start(queue: .global(qos: .userInitiated))
            wire = socket
            owner = grant
            grant.sequence += 1
            serial = grant.sequence
            index = 0
            sampled = now
            byteCount = 0
            rate = ""
            format = ""
            let prefix = "request|\(grant.id)|\(serial)|plan|-1|"
            let digest = LocalBoardRoute.hex(SHA256.hash(data: Data(command.utf8)))
            let proof = LocalBoardRoute.hex(HMAC<SHA256>.authenticationCode(for: Data((prefix + digest).utf8), using: grant.key))
            packet = Data(("POST /api/plan HTTP/1.1\r\nHost: \(host):18765\r\nConnection: Upgrade\r\nUpgrade: board-frame1\r\n" +
                           "X-Board-Client: 1\r\nX-Lan-Grant: \(grant.id)\r\nX-Lan-Sequence: \(serial)\r\n" +
                           "X-Lan-Mac: \(proof)\r\nContent-Length: 18\r\n\r\n" + command).utf8)
        }
        guard let socket = wire else { return nil }
        let timeout = Task {
            try? await Task.sleep(nanoseconds: 1_800_000_000)
            if !Task.isCancelled { socket.cancel() }
        }
        defer { timeout.cancel() }
        do {
            return try await withTaskCancellationHandler(operation: {
                try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                    socket.send(content: packet, completion: .contentProcessed { error in
                        if let error { continuation.resume(throwing: error) }
                        else { continuation.resume() }
                    })
                }
                if opening {
                    guard try await read(socket, hello.count) == hello else { throw PreviewFailure.invalidFrame }
                }
                let head = try await read(socket, 68)
                let length = head.prefix(4).reversed().reduce(0) { $0 * 256 + Int($1) }
                guard (7...1572876).contains(length),
                      let proof = LocalBoardRoute.decodeHex(String(decoding: head.dropFirst(4), as: UTF8.self)) else {
                    throw PreviewFailure.invalidFrame
                }
                let data = try await read(socket, length)
                let signed = "push|\(grant.id)|\(serial)|\(index)|" + LocalBoardRoute.hex(SHA256.hash(data: data))
                guard HMAC<SHA256>.isValidAuthenticationCode(proof, authenticating: Data(signed.utf8), using: grant.key)
                else { throw PreviewFailure.invalidFrame }
                expected = length > 12 ? String(command.prefix(10)) + String(decoding: data[3..<11], as: UTF8.self) : command
                last = ProcessInfo.processInfo.systemUptime
                index += 1
                byteCount += length
                if length > 13 { format = data[12] == 86 ? "H264" : (data[12] == 68 ? "D1" : "JPEG") }
                if last - sampled >= 1.5 {
                    rate = String(format: " %.1f Mb/s", Double(byteCount) * 8e-6 / (last - sampled))
                    sampled = last
                    byteCount = 0
                }
                return data
            }, onCancel: { socket.cancel() })
        } catch {
            close()
            try Task.checkCancellation()
            retry = ProcessInfo.processInfo.systemUptime + 1.5
            return nil
        }
    }
}

@MainActor final class BoardControl: ObservableObject {
    @Published var connection: Connection? {
        didSet {
            if oldValue?.base != connection?.base || oldValue?.token != connection?.token {
                resetPreviewPath()
            }
        }
    }
    // 消息中心由独立的 SwiftUI sheet 承载，外层提醒轮询须跟随它暂停和恢复。
    @Published var inboxPresented = false
    @Published var inboxDirectRoom: Connection? = nil
    // UIKit 弹窗内切到消息中心不会触发首页 sheet，需独立暂停前台提醒轮询。
    @Published var inboxNoticeVisible = false
    @Published var rooms: [Connection] = []
    @Published var nickname = ""
    @Published var username = ""
    @Published var password = ""
    @Published var confirmPassword = ""
    @Published var registeringTeacher = false
    @Published var signedInUser = ""
    @Published var schoolOrigin: URL?
    @Published var schoolToken = ""
    @Published var ownedRoomIds: Set<String> = []
    var hasSchoolSession: Bool { schoolOrigin != nil && !schoolToken.isEmpty }
    private static let accountUserKey = "classboard.account.user"
    private static let accountOriginKey = "classboard.account.origin"
    private static let accountTokenKey = "classboard.account.token"
    private var aliases: [String: String]
    private var removed: Set<URL>
    init() {
        let seconds = UserDefaults.standard.integer(forKey: Self.expiryKey)
        expiry = [0, 60, 600, 3600, 86400].contains(seconds) ? seconds : 0
        let saved = StoredBoard.load()
        StoredBoard.migrateAccessibilityIfNeeded()
        aliases = saved.aliases
        removed = saved.removed
        let list = saved.rooms
        rooms = list
        let defaults = UserDefaults.standard
        let storedUser = defaults.string(forKey: Self.accountUserKey) ?? ""
        let storedOrigin = defaults.string(forKey: Self.accountOriginKey).flatMap { URL(string: $0) }
        // 旧令牌只迁移一次，钥匙串不可写时清除明文，必要时重新登录。
        var storedToken = storedOrigin.flatMap { StoredBoard.accountToken(origin: $0) } ?? ""
        if storedToken.isEmpty, let origin = storedOrigin,
           let legacy = defaults.string(forKey: Self.accountTokenKey), !legacy.isEmpty,
           StoredBoard.saveAccount(origin: origin, token: legacy) {
            storedToken = legacy
        }
        defaults.removeObject(forKey: Self.accountTokenKey)
        if let origin = storedOrigin, !storedToken.isEmpty {
            signedInUser = storedUser
            schoolOrigin = origin
            schoolToken = storedToken
        } else if let firstSchool = list.first(where: { $0.roomId != nil && !$0.token.isEmpty }), let origin = firstSchool.serverOrigin {
            signedInUser = storedUser
            schoolOrigin = origin
            schoolToken = firstSchool.token
        }
        connection = list.first(where: { $0.base.absoluteString == defaults.string(forKey: "classboard.active") }) ?? list.first
        pathMonitor.pathUpdateHandler = { [weak self] path in
            let online = path.status == .satisfied
            Task { @MainActor [weak self] in
                guard let self else { return }
                // 切网前的探测结果即使晚到也不能覆盖新网络的路由。
                self.networkEpoch += 1
                self.localProbes.values.forEach { $0.cancel() }
                self.localProbes.removeAll()
                self.localRoutes.removeAll()
                self.nextLocalProbe.removeAll()
                self.resetPreviewPath(online: online)
            }
        }
        pathMonitor.start(queue: DispatchQueue(label: "school.classboard.network"))
    }
    private func saveSchoolSession(user: String, origin: URL, token: String) throws {
        guard StoredBoard.saveAccount(origin: origin, token: token) else {
            throw BoardError(boardString("无法保存到本机，请重试。"))
        }
        ownedRoomIds = []
        signedInUser = user
        schoolOrigin = origin
        schoolToken = token
        let defaults = UserDefaults.standard
        defaults.set(user, forKey: Self.accountUserKey)
        defaults.set(origin.absoluteString, forKey: Self.accountOriginKey)
        defaults.removeObject(forKey: Self.accountTokenKey)
    }
    private func clearSchoolSession() {
        StoredBoard.deleteAccount()
        signedInUser = ""
        schoolOrigin = nil
        schoolToken = ""
        ownedRoomIds = []
        let defaults = UserDefaults.standard
        defaults.removeObject(forKey: Self.accountUserKey)
        defaults.removeObject(forKey: Self.accountOriginKey)
        defaults.removeObject(forKey: Self.accountTokenKey)
    }
    func choose(_ room: Connection?) {
        connection = room; password = ""; confirmPassword = ""; pin = ""; address = ""; nickname = ""; status = ""; text = ""
        UserDefaults.standard.set(room?.base.absoluteString, forKey: "classboard.active")
    }
    private func accountExchange(origin: URL, token: String, action: String, fields: [(String, String)] = []) async throws -> String {
        let safe = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")
        let body = fields.compactMap { k, v -> String? in
            guard let ek = k.addingPercentEncoding(withAllowedCharacters: safe),
                  let ev = v.addingPercentEncoding(withAllowedCharacters: safe) else { return nil }
            return ek + "=" + ev
        }.joined(separator: "&")
        var req = URLRequest(url: origin.appendingPathComponent("account").appendingPathComponent(action))
        req.timeoutInterval = 20
        req.httpMethod = "POST"
        req.httpBody = Data(body.utf8)
        req.setValue("1", forHTTPHeaderField: "X-Board-Client")
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        if !token.isEmpty { req.setValue(token, forHTTPHeaderField: "X-Board-Key") }
        let (data, response) = try await network.data(for: req)
        let code = (response as? HTTPURLResponse)?.statusCode ?? 0
        let text = String(decoding: data, as: UTF8.self)
        guard code == 200 else {
            if action == "nickname" && code == 404 { throw BoardError(boardString("请先更新学校服务器。")) }
            if action == "nickname" && code == 400 { throw BoardError(boardString("昵称格式无效，最多 20 个字符。")) }
            if code == 409 || text == "exists" { throw BoardError(boardString("该账号或教室编号已被占用，请更换后再试。")) }
            if code == 429 || text == "wait" { throw BoardError(boardString("操作过于频繁，请稍后再试。")) }
            if code == 403 || text == "denied" { throw BoardError(boardString("没有此教室的管理权限或登录已失效。")) }
            if code == 404 || text == "missing" { throw BoardError(boardString("未找到对应教室，请刷新后重试。")) }
            if code == 400 || text == "invalid" { throw BoardError(boardString("输入格式无效，请核对编号与密码要求。")) }
            throw BoardError(boardString("请求失败，请检查服务器连接或稍后重试。"))
        }
        return text
    }
    // nil 只读，空字符串清除署名。登录切换后禁止将旧昵称带入新账号。
    func accountNickname(_ value: String? = nil) async throws -> String {
        guard let origin = schoolOrigin, !schoolToken.isEmpty else { throw CancellationError() }
        let token = schoolToken
        let fields = value.map { [("nickname", $0)] } ?? []
        let result = try await accountExchange(origin: origin, token: token, action: "nickname", fields: fields)
        try Task.checkCancellation()
        guard origin == schoolOrigin, token == schoolToken else { throw CancellationError() }
        return result
    }

    func refreshAccountInfo() async {
        guard let origin = schoolOrigin, !schoolToken.isEmpty else { return }
        // 两次请求使用同一会话快照，退出或切换学校后丢弃迟到响应。
        let token = schoolToken
        let who = try? await accountExchange(origin: origin, token: token, action: "who")
        guard schoolOrigin == origin, schoolToken == token else { return }
        if let who = who {
            let trimmed = who.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                signedInUser = trimmed
                UserDefaults.standard.set(trimmed, forKey: Self.accountUserKey)
            }
        }
        if let ownedRaw = try? await accountExchange(origin: origin, token: token, action: "owned-rooms") {
            guard schoolOrigin == origin, schoolToken == token else { return }
            var ids = Set<String>()
            for line in ownedRaw.split(separator: "\n") {
                let cols = line.split(separator: "\t")
                if let first = cols.first, !first.isEmpty { ids.insert(String(first)) }
            }
            ownedRoomIds = ids
        }
    }
    func isOwnedSchoolRoom(_ room: Connection) -> Bool {
        guard let id = room.roomId, let origin = room.serverOrigin, origin == schoolOrigin else { return false }
        return ownedRoomIds.contains(id)
    }
    // 在账户管理中直接注册学校教室并同步列表，保持退出设置前的当前选中班级不变。
    func createSchoolRoom(id rawId: String, label rawLabel: String, password: String) async throws {
        guard let origin = schoolOrigin, !schoolToken.isEmpty else {
            throw BoardError(boardString("请先登录学校教师账号。"))
        }
        let id = rawId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let label = rawLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        guard id.range(of: "^[a-z0-9][a-z0-9-]{0,30}$", options: .regularExpression) != nil else {
            throw BoardError(boardString("教室编号需为 1–31 位小写字母、数字或连字符，且以字母或数字开头。"))
        }
        guard !label.isEmpty, label.count <= 96 else {
            throw BoardError(boardString("请输入 1 至 96 字的教室名称。"))
        }
        guard password.unicodeScalars.count >= 10, password.utf8.count <= 128 else {
            throw BoardError(boardString("白板登录密码至少 10 位且不超过 128 字节。"))
        }
        let token = schoolToken
        _ = try await accountExchange(origin: origin, token: token, action: "create-room", fields: [
            ("id", id), ("label", label), ("password", password)
        ])
        guard schoolOrigin == origin, schoolToken == token else { throw CancellationError() }
        let rows = try await accountExchange(origin: origin, token: token, action: "rooms")
        guard schoolOrigin == origin, schoolToken == token else { throw CancellationError() }
        let allowed = parseRooms(rows, origin: origin, token: token)
        let previousBase = connection?.base
        removed.remove(origin.appendingPathComponent("b").appendingPathComponent(id))
        let visible = allowed.filter { !removed.contains($0.base) }
        rooms.removeAll { $0.serverOrigin == origin }
        rooms.append(contentsOf: visible)
        ownedRoomIds.insert(id)
        _ = StoredBoard.save(rooms, removed: removed, aliases: aliases)
        if let prev = previousBase, let kept = rooms.first(where: { $0.base == prev }) {
            connection = kept
        } else if connection == nil {
            choose(rooms.first)
        }
    }
    // 在账户管理中添加局域网教室，保持退出设置前的当前选中班级不变。
    func addLocalRoom(address rawAddress: String, pin rawPin: String, nickname rawNick: String) async throws {
        var board = try Connection.parse(rawAddress, pin: rawPin)
        guard board.base.scheme == "http" else {
            throw BoardError(boardString("请输入局域网白板的 HTTP / IPv4 地址和 8 位配对码。"))
        }
        board.token = try await call(board, "pair", board.pin)
        guard board.token.utf8.count == 32,
              board.token.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
            throw BoardError(boardString("未收到有效配对确认。"))
        }
        let nick = rawNick.trimmingCharacters(in: .whitespacesAndNewlines)
        if !nick.isEmpty { board.name = nick }
        board.alias = aliases[board.base.absoluteString]
        let previousBase = connection?.base
        rooms.removeAll { $0.base == board.base }
        rooms.append(board)
        guard StoredBoard.save(rooms, removed: removed, aliases: aliases) else {
            throw BoardError(boardString("无法保存到本机，请重试。"))
        }
        if let prev = previousBase, let kept = rooms.first(where: { $0.base == prev }) {
            connection = kept
        } else if connection == nil {
            choose(board)
        }
    }
    // 本地管理班级改名：归属当前教师的学校教室直接同步到服务端，其余教室更新本机名称。
    func renameRoomSync(_ room: Connection, to input: String) async throws {
        let value = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty && value.count <= 96 else { throw BoardError(boardString("请输入 1 至 96 个字的班级名称。")) }
        if let id = room.roomId, let origin = room.serverOrigin, origin == schoolOrigin, !schoolToken.isEmpty, ownedRoomIds.contains(id) {
            let token = schoolToken
            _ = try await accountExchange(origin: origin, token: token, action: "rename-room", fields: [
                ("id", id), ("label", value)
            ])
            guard schoolOrigin == origin, schoolToken == token else { throw CancellationError() }
            guard let i = rooms.firstIndex(where: { $0.base == room.base }) else { return }
            var next = rooms
            next[i].name = value
            next[i].alias = nil
            var names = aliases
            names.removeValue(forKey: room.base.absoluteString)
            guard StoredBoard.save(next, removed: removed, aliases: names) else {
                throw BoardError(boardString("服务端已更新，但无法保存到本机。"))
            }
            aliases = names
            rooms = next
            if connection?.base == room.base { connection = next[i] }
            return
        }
        try rename(room.base, to: value)
    }
    func resetBoardPassword(for room: Connection, password: String) async throws {
        guard let id = room.roomId, let origin = room.serverOrigin, origin == schoolOrigin, !schoolToken.isEmpty else {
            throw BoardError(boardString("仅支持为归属当前教师账号的学校教室重置白板密码。"))
        }
        guard password.unicodeScalars.count >= 10, password.utf8.count <= 128 else {
            throw BoardError(boardString("白板登录密码至少 10 位且不超过 128 字节。"))
        }
        _ = try await accountExchange(origin: origin, token: schoolToken, action: "board-password", fields: [
            ("id", id), ("password", password)
        ])
    }
    // 本地管理班级删除：归属当前教师的学校教室直接同步删除服务端教室，其余教室仅从本机移除。
    func deleteRoomSync(_ room: Connection) async throws {
        if let id = room.roomId, let origin = room.serverOrigin, origin == schoolOrigin, !schoolToken.isEmpty, ownedRoomIds.contains(id) {
            let token = schoolToken
            _ = try await accountExchange(origin: origin, token: token, action: "delete-room", fields: [("id", id)])
            guard schoolOrigin == origin, schoolToken == token else { throw CancellationError() }
            let next = rooms.filter { $0.base != room.base }
            var names = aliases
            names.removeValue(forKey: room.base.absoluteString)
            ownedRoomIds.remove(id)
            _ = StoredBoard.save(next, removed: removed, aliases: names)
            aliases = names
            rooms = next
            localRoutes[room.base] = nil
            localProbes.removeValue(forKey: room.base)?.cancel()
            clearChatState(room.inboxKey)
            if connection?.base == room.base { choose(next.first) }
            return
        }
        try forget(room.base)
    }
    // 会话内访问过的班级可能早已从本机列表移除，退出时仍须清理这些草稿。
    private func clearChatState(_ key: String) {
        for suffix in ["", ".draft", ".retry", ".seen"] {
            UserDefaults.standard.removeObject(forKey: key + suffix)
        }
        feedbackHistory.removeValue(forKey: key)
    }
    private func chatIndex(_ token: String) -> String {
        "chat.keys." + Data(SHA256.hash(data: Data(token.utf8))).base64EncodedString()
    }
    func signOut() throws {
        closeInputSocket()
        closePreviewSocket()
        guard let origin = schoolOrigin ?? connection?.serverOrigin else { return }
        let token = !schoolToken.isEmpty ? schoolToken : (connection?.token ?? "")
        let signedOut = rooms.filter { $0.serverOrigin == origin && (token.isEmpty || $0.token == token) }
        let remaining = rooms.filter { $0.serverOrigin != origin || (!token.isEmpty && $0.token != token) }
        guard StoredBoard.save(remaining, removed: removed, aliases: aliases) else {
            throw BoardError(boardString("无法保存到本机，请重试。"))
        }
        if let first = signedOut.first { InboxLocalCache.clear(for: first) }
        for item in signedOut {
            localProbes.removeValue(forKey: item.base)?.cancel()
            localRoutes[item.base] = nil
            nextLocalProbe[item.base] = nil
            clearChatState(item.inboxKey)
        }
        let index = chatIndex(token)
        for key in UserDefaults.standard.stringArray(forKey: index) ?? [] { clearChatState(key) }
        UserDefaults.standard.removeObject(forKey: index)
        clearSchoolSession()
        rooms = remaining
        choose(remaining.first)
        username = ""
        address = origin.absoluteString
        if !token.isEmpty {
            var request = URLRequest(url: origin.appendingPathComponent("account/logout"), timeoutInterval: 8)
            request.httpMethod = "POST"
            request.setValue("1", forHTTPHeaderField: "X-Board-Client")
            request.setValue(token, forHTTPHeaderField: "X-Board-Key")
            Task { _ = try? await network.data(for: request) }
        }
    }

    func rename(_ base: URL, to input: String) throws {
        let value = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty && value.count <= 40 else { throw BoardError(boardString("请输入 1 至 40 个字的班级名称。")) }
        guard let i = rooms.firstIndex(where: { $0.base == base }) else { throw BoardError(boardString("找不到这个班级。")) }
        var next = rooms
        next[i].alias = value
        var names = aliases
        names[base.absoluteString] = value
        guard StoredBoard.save(next, removed: removed, aliases: names) else { throw BoardError(boardString("无法保存到本机，请重试。")) }
        aliases = names
        rooms = next
        if connection?.base == base { connection = next[i] }
    }
    func forget(_ base: URL) throws {
        let next = rooms.filter { $0.base != base }
        var hidden = removed
        if base.scheme == "https" { hidden.insert(base) }
        var names = aliases
        names.removeValue(forKey: base.absoluteString)
        guard StoredBoard.save(next, removed: hidden, aliases: names) else { throw BoardError(boardString("无法保存到本机，请重试。")) }
        aliases = names
        removed = hidden
        if let item = rooms.first(where: { $0.base == base }) { clearChatState(item.inboxKey) }
        rooms = next
        localRoutes[base] = nil
        localProbes.removeValue(forKey: base)?.cancel()
        if connection?.base == base { choose(next.first) }
    }
    static let defaultServerOrigin = "https://8.148.75.27"
    @Published var address = BoardControl.defaultServerOrigin {
        didSet {
            // 手输、快捷切换与扫码共用这个入口。扫码在更新地址后才填入新配对码。
            guard address != oldValue else { return }
            password = ""
            confirmPassword = ""
            pin = ""
        }
    }
    @Published var pin = ""
    private static let expiryKey = "teacher.delivery.expiry"
    @Published var expiry: Int {
        didSet { UserDefaults.standard.set(expiry, forKey: Self.expiryKey) }
    }
    @Published var text = ""
    @Published var status = "" { didSet { statusTone = .progress } }
    @Published private(set) var statusTone: BoardNoticeTone = .progress

    // status 的 didSet 会恢复进度色，先更新文案再设置最终提示颜色。
    func reportStatus(_ text: String, tone: BoardNoticeTone) {
        status = text
        statusTone = tone
    }
    @Published var busy = false
    private var operation: Task<Void, Never>?
    private var generation = 0
    private let network = URLSession(configuration: .ephemeral, delegate: NoRedirect(), delegateQueue: nil)

    // 操控与长轮询、高清取帧分开建池。资源超时包含排队和响应正文，避免慢帧一直占住输入。
    private static func inputSession(local: Bool) -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.allowsCellularAccess = !local
        config.timeoutIntervalForResource = local ? 2 : 4
        config.waitsForConnectivity = false
        return URLSession(configuration: config, delegate: NoRedirect(), delegateQueue: nil)
    }
    private let inputNetwork = BoardControl.inputSession(local: false)
    private let localInputNetwork = BoardControl.inputSession(local: true)

    private var networkEpoch = 0
    private var localRoutes: [URL: LocalBoardRoute] = [:]
    private var nextLocalProbe: [URL: TimeInterval] = [:]
    private var localProbes: [URL: Task<LocalBoardRoute?, Never>] = [:]
    private lazy var localNetwork: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.allowsCellularAccess = false
        config.timeoutIntervalForResource = 12
        return URLSession(configuration: config, delegate: NoRedirect(), delegateQueue: nil)
    }()

    // 仅查询当前会话有效的直连，调节帧率本身不触发授权或网络探测。
    func hasDirectPreview(_ room: Connection) -> Bool {
        if room.base.scheme == "http" { return true }
        guard let route = localRoutes[room.base] else { return false }
        return route.account == room.token && route.expires > ProcessInfo.processInfo.systemUptime
    }

    // 同网探测只提供候选地址。校验临时授权后才能复用连接，学校令牌不应直接交给候选地址。
    private func localRoute(for room: Connection, cachedOnly: Bool = false) async -> LocalBoardRoute? {
        guard room.base.scheme == "https", !room.token.isEmpty,
              rooms.contains(where: { $0.base == room.base && $0.token == room.token }) else { return nil }
        let tick = ProcessInfo.processInfo.systemUptime
        let cached = localRoutes[room.base].flatMap { route in
            route.account == room.token && route.expires > tick ? route : nil
        }
        // 剩余五秒由下一次普通请求发起续期，操控和调速只读缓存，不等地址探测。
        if cachedOnly || (cached?.expires ?? tick) - tick > 5 { return cached }
        let epoch = networkEpoch
        if localProbes[room.base] == nil {
            guard tick >= nextLocalProbe[room.base, default: 0] else { return cached }
            localProbes[room.base] = Task { @MainActor [self] () -> LocalBoardRoute? in
                guard !Task.isCancelled else { return nil }
                let result = await probeLocalRoute(room)
                // 退出、换网或重新登录会取消本任务。旧任务不能清掉同一地址的新探测。
                guard !Task.isCancelled, epoch == networkEpoch else { return nil }
                localProbes[room.base] = nil
                guard rooms.contains(where: { $0.base == room.base && $0.token == room.token }) else { return nil }
                let now = ProcessInfo.processInfo.systemUptime
                guard let result, result.expires > now else {
                    nextLocalProbe[room.base] = cached.map { max(now, $0.expires) } ?? (now + 12)
                    return nil
                }
                localRoutes[room.base] = result
                nextLocalProbe[room.base] = nil
                return result
            }
        }
        if let cached { return cached }
        guard let running = localProbes[room.base], let result = await running.value,
              epoch == networkEpoch, result.account == room.token, localRoutes[room.base] === result,
              result.expires > ProcessInfo.processInfo.systemUptime else { return nil }
        return result
    }

    private func probeLocalRoute(_ room: Connection) async -> LocalBoardRoute? {
        var request = URLRequest(url: room.base.appendingPathComponent("api").appendingPathComponent("plan"), timeoutInterval: 2)
        request.httpMethod = "POST"
        request.httpBody = Data("lan1".utf8)
        request.setValue("1", forHTTPHeaderField: "X-Board-Client")
        request.setValue(room.token, forHTTPHeaderField: "X-Board-Key")
        guard let (data, response) = try? await network.data(for: request),
              (response as? HTTPURLResponse)?.statusCode == 200 else { return nil }
        let fields = String(decoding: data, as: UTF8.self).split(separator: "|")
        guard fields.count >= 4, fields[0] == "L1", fields[1].count == 32, fields[2].count == 64,
              LocalBoardRoute.decodeHex(String(fields[1])) != nil,
              let key = LocalBoardRoute.decodeHex(String(fields[2])) else { return nil }
        let grant = LocalBoardRoute(id: String(fields[1]), key: key, account: room.token)
        for host in fields.dropFirst(3).prefix(4) {
            guard let candidate = try? Connection.parse(String(host), pin: "00000000"),
                  candidate.base.scheme == "http", candidate.base.host?.hasPrefix("100.") == false else { continue }
            let check = try? await grant.exchange(using: localNetwork, address: candidate.base, action: "status",
                                                   body: Data(), revision: nil, timeout: 0.4)
            if check?.1 == 200 {
                grant.address = candidate.base
                return grant
            }
        }
        return nil
    }

    private func invalidateLocalRoute(_ room: Connection) {
        localRoutes[room.base] = nil
        nextLocalProbe[room.base] = ProcessInfo.processInfo.systemUptime + 4
    }

    private func advanceLocalRevision(_ data: Data) -> Data {
        let parts = String(decoding: data, as: UTF8.self).split(separator: "|")
        guard parts.count == 2, ["idle", "text", "read", "photo", "audio"].contains(String(parts[0])),
              let revision = Int(parts[1]) else { return data }
        return Data("\(parts[0])|\(revision + LocalBoardRoute.revisionBase)".utf8)
    }

    func supportsLocalFiles(_ room: Connection) async -> Bool {
        if room.base.scheme != "https" { return true }
        return (try? await classroomFile(room, "filefeatures", local: true)) == "file1"
    }

    func classroomFile(_ room: Connection, _ action: String, _ text: String = "",
                       revision: Int? = nil, payload: Data? = nil, local: Bool) async throws -> String {
        guard local, room.base.scheme == "https" else {
            return try await call(room, action, text, revision: revision, payload: payload,
                                  observing: true, allowLocal: false)
        }
        guard let grant = await localRoute(for: room), let address = grant.address else {
            throw BoardError(boardString("局域网连接已失效。请重试。"))
        }
        let (response, code) = try await grant.exchange(using: localNetwork, address: address, action: action,
                                                       body: payload ?? Data(text.utf8), revision: revision, timeout: 10)
        let value = String(decoding: response, as: UTF8.self)
        guard code == 200 else {
            switch value {
            case "file-name": throw BoardError(boardString("文件名不适用于 Windows，请重命名后再发送。"))
            case "file-busy": throw BoardError(boardString("这个教室还有文件等待保存，请稍后重试。"))
            case "storage": throw BoardError(boardString("白板无法保存文件，请检查磁盘空间和文件夹权限。"))
            default: throw BoardError(boardString("白板未能完成操作，请重试。"))
            }
        }
        return value
    }

    func barkSettings(_ room: Connection, command: String) async throws -> (enabled: Bool, includeContent: Bool) {
        guard room.base.scheme == "https", !room.token.isEmpty,
              var origin = URLComponents(url: room.base, resolvingAgainstBaseURL: false) else {
            throw BoardError(boardString("请先登录学校教师账号。"))
        }
        origin.path = "/account/bark"
        guard let url = origin.url else { throw BoardError(boardString("服务器地址无效。")) }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 10)
        request.httpMethod = "POST"
        request.httpBody = Data(command.utf8)
        request.setValue("1", forHTTPHeaderField: "X-Board-Client")
        request.setValue(room.token, forHTTPHeaderField: "X-Board-Key")
        let (data, response) = try await network.data(for: request)
        try Task.checkCancellation()
        switch (response as? HTTPURLResponse)?.statusCode {
        case 200:
            let text = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            if text == "disabled" { return (false, false) }
            if text == "enabled\n1" { return (true, true) }
            if text == "enabled\n0" || text == "enabled" { return (true, false) }
        case 400: throw BoardError(boardString("Bark 推送地址无效。"))
        case 403: throw BoardError(boardString("请重新登录学校账号。"))
        case 404: throw BoardError(boardString("请更新学校服务器以启用 Bark。"))
        default: break
        }
        throw BoardError(boardString("无法读取或保存 Bark 设置。"))
    }

    func bootNotifySettings(_ room: Connection, command: String) async throws -> Bool {
        guard room.base.scheme == "https", !room.token.isEmpty,
              var origin = URLComponents(url: room.base, resolvingAgainstBaseURL: false) else {
            throw BoardError(boardString("请先登录学校教师账号。"))
        }
        origin.path = "/account/bootnotify"
        guard let url = origin.url else { throw BoardError(boardString("服务器地址无效。")) }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 10)
        request.httpMethod = "POST"
        request.httpBody = Data(command.utf8)
        request.setValue("1", forHTTPHeaderField: "X-Board-Client")
        request.setValue(room.token, forHTTPHeaderField: "X-Board-Key")
        let (data, response) = try await network.data(for: request)
        try Task.checkCancellation()
        if (response as? HTTPURLResponse)?.statusCode == 200 {
            let reply = String(decoding: data, as: UTF8.self)
            if reply == "on" { return true }
            if reply == "off" { return false }
        }
        throw BoardError(boardString("无法读取或保存白板状态通知设置。"))
    }

    func boardStatusEvents(_ room: Connection) async throws -> [BoardStatusEvent] {
        guard room.base.scheme == "https", !room.token.isEmpty,
              var origin = URLComponents(url: room.base, resolvingAgainstBaseURL: false) else {
            throw BoardError(boardString("请先登录学校教师账号。"))
        }
        origin.path = "/account/board-status-events"
        guard let url = origin.url else { throw BoardError(boardString("服务器地址无效。")) }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 10)
        request.httpMethod = "POST"
        request.setValue("1", forHTTPHeaderField: "X-Board-Client")
        request.setValue(room.token, forHTTPHeaderField: "X-Board-Key")
        let (data, response) = try await network.data(for: request)
        try Task.checkCancellation()
        guard (response as? HTTPURLResponse)?.statusCode == 200 else {
            throw BoardError(boardString("无法读取白板状态通知。"))
        }
        let text = String(decoding: data, as: UTF8.self)
        var list: [BoardStatusEvent] = []
        for line in text.split(separator: "\n", omittingEmptySubsequences: true) {
            let parts = line.split(separator: "\t", omittingEmptySubsequences: false)
            guard parts.count >= 5,
                  let seq = Int64(parts[0]),
                  let ts = Double(parts[4]) else { continue }
            list.append(BoardStatusEvent(
                id: seq,
                roomId: String(parts[1]),
                roomLabel: String(parts[2]),
                online: parts[3] == "online",
                date: Date(timeIntervalSince1970: ts)
            ))
        }
        return list
    }

    /// 拉取当前账号可见的所有头像哈希（本人、好友教师、授权教室），供本地缓存增量同步。
    func avatarHashes(origin: URL, token: String) async throws -> [String: String] {
        guard origin.scheme == "https", !token.isEmpty,
              var comp = URLComponents(url: origin, resolvingAgainstBaseURL: false) else {
            return [:]
        }
        comp.path = "/account/avatar-hashes"
        guard let url = comp.url else { return [:] }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 10)
        request.httpMethod = "POST"
        request.setValue("1", forHTTPHeaderField: "X-Board-Client")
        request.setValue(token, forHTTPHeaderField: "X-Board-Key")
        let (data, response) = try await network.data(for: request)
        try Task.checkCancellation()
        guard (response as? HTTPURLResponse)?.statusCode == 200 else { return [:] }
        var out: [String: String] = [:]
        for line in String(decoding: data, as: UTF8.self).split(separator: "\n", omittingEmptySubsequences: true) {
            let parts = line.split(separator: "\t", maxSplits: 1, omittingEmptySubsequences: false)
            if parts.count == 2 {
                out[String(parts[0])] = String(parts[1]).trimmingCharacters(in: .whitespacesAndNewlines)
            }
        }
        return out
    }

    /// 按目标标识（u:<uid> 或 r:<roomId>）下载头像二进制数据；404 返回 nil。
    func avatarGet(origin: URL, token: String, target: String) async throws -> Data? {
        guard origin.scheme == "https", !token.isEmpty, !target.isEmpty,
              var comp = URLComponents(url: origin, resolvingAgainstBaseURL: false) else {
            return nil
        }
        comp.path = "/account/avatar-get"
        guard let url = comp.url else { return nil }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 15)
        request.httpMethod = "POST"
        request.httpBody = Data(target.utf8)
        request.setValue("1", forHTTPHeaderField: "X-Board-Client")
        request.setValue(token, forHTTPHeaderField: "X-Board-Key")
        let (data, response) = try await network.data(for: request)
        try Task.checkCancellation()
        guard let code = (response as? HTTPURLResponse)?.statusCode else { return nil }
        if code == 404 { return nil }
        guard code == 200, !data.isEmpty else { return nil }
        return data
    }

    /// 上传或清空本人/教室头像（data 为空表示恢复默认 👽）；返回服务端新哈希或 "cleared"。
    func avatarSet(origin: URL, token: String, target: String, data: Data) async throws -> String {
        guard origin.scheme == "https", !token.isEmpty,
              var comp = URLComponents(url: origin, resolvingAgainstBaseURL: false) else {
            throw BoardError(boardString("请先登录学校教师账号。"))
        }
        comp.path = "/account/avatar-set"
        guard let url = comp.url else { throw BoardError(boardString("服务器地址无效。")) }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 20)
        request.httpMethod = "POST"
        request.httpBody = data
        request.setValue("1", forHTTPHeaderField: "X-Board-Client")
        request.setValue(token, forHTTPHeaderField: "X-Board-Key")
        request.setValue(target, forHTTPHeaderField: "X-Board-Target")
        if !data.isEmpty {
            request.setValue("image/jpeg", forHTTPHeaderField: "Content-Type")
        }
        let (respData, response) = try await network.data(for: request)
        try Task.checkCancellation()
        let code = (response as? HTTPURLResponse)?.statusCode ?? 0
        if code == 200 {
            return String(decoding: respData, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if code == 403 { throw BoardError(boardString("没有修改该头像的权限。")) }
        if code == 413 { throw BoardError(boardString("头像文件过大，请重新裁剪。")) }
        throw BoardError(boardString("头像上传失败，请稍后重试。"))
    }

    /// 查询服务端与当前教室白板端的在线状态和版本号，供「关于课堂白板」页面展示。
    func fetchVersions(for room: Connection?) async -> (server: String, board: String) {
        guard let room else { return (boardString("未连接"), boardString("未选择教室")) }
        var serverText = boardString("局域网直连")
        if room.roomId != nil, let origin = room.serverOrigin, let url = URL(string: "/version", relativeTo: origin) {
            var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 8)
            request.httpMethod = "GET"
            if let (data, response) = try? await network.data(for: request),
               let http = response as? HTTPURLResponse, http.statusCode == 200,
               let text = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines), !text.isEmpty {
                serverText = boardString("在线") + " · v" + text
            } else {
                serverText = boardString("离线或无法连接")
            }
        }
        let boardText: String
        do {
            let raw = try await call(room, "boardversion").trimmingCharacters(in: .whitespacesAndNewlines)
            // boardversion 只在白板 8 秒内轮询过时返回版本，因此非 offline 即视为在线。
            if raw == "offline" { boardText = boardString("离线") }
            else if raw.isEmpty || raw == "unknown" { boardText = boardString("在线") + " · " + boardString("版本未知") }
            else { boardText = boardString("在线") + " · v" + raw }
        } catch {
            boardText = boardString("状态获取失败")
        }
        return (serverText, boardText)
    }

    func call(_ board: Connection, _ action: String, _ text: String = "", revision: Int? = nil, payload: Data? = nil, channel: String = "api", observing: Bool = false,
              allowLocal: Bool = true) async throws -> String {
        let data = try await exchange(board, action, text, revision: revision, payload: payload,
                                      channel: channel, observing: observing, allowLocal: allowLocal)
        return String(decoding: data, as: UTF8.self)
    }

    private let pathMonitor = NWPathMonitor()
    deinit { pathMonitor.cancel() }
    private var previewExpected: String?
    var receivingStream: Bool { previewExpected != nil }

    // 仅预建鉴权连接。用户开始查看之前不发送订阅，也不采集屏幕。
    private func resetPreviewPath(online: Bool = true) {
        closePreviewSocket()
        closeInputSocket()
        previewRetry = 0
        wireRetry = 0
        guard online, let room = connection, room.base.scheme == "https",
              !hasDirectPreview(room) else { return }
        previewOwner = room
        previewWire = openPhotoSocket(room)
        previewLast = ProcessInfo.processInfo.systemUptime
    }
    private var previewWire: URLSessionWebSocketTask?
    private var previewOwner: Connection?
    private var previewVideoID: UUID?
    private var previewBusy = false
    private var previewLast: TimeInterval = 0
    private var previewRetry: TimeInterval = 0

    private func closePreviewSocket() {
        previewWire?.cancel(with: .goingAway, reason: nil)
        previewWire = nil
        previewExpected = nil
        previewOwner = nil
        previewVideoID = nil
    }

    // 大帧单独占用连接。读帧超时可以回退 HTTPS，权限拒绝则沿用原错误处理。
    private func wirePreview(_ room: Connection, _ command: String, stream: LanPreview?) async throws -> (Data, Int)? {
        let now = ProcessInfo.processInfo.systemUptime
        let videoID = stream?.relayID
        guard !previewBusy, now >= previewRetry else { return nil }
        previewBusy = true
        defer { previewBusy = false }
        if previewOwner?.base != room.base || previewOwner?.token != room.token || now - previewLast > (receivingStream ? 1.6 : 18)
            || (receivingStream && (previewExpected != command || previewVideoID != videoID)) {
            closePreviewSocket()
        }
        let opening = !receivingStream
        if previewWire == nil {
            previewWire = openPhotoSocket(room)
            previewOwner = room
        }
        guard let socket = previewWire else { return nil }
        let timeout = Task {
            try? await Task.sleep(nanoseconds: 4_000_000_000)
            if !Task.isCancelled { socket.cancel(with: .goingAway, reason: nil) }
        }
        defer { timeout.cancel() }
        do {
            return try await withTaskCancellationHandler(operation: {
                if opening {
                    guard case .string("photo1") = try await socket.receive() else { throw URLError(.badServerResponse) }
                }
                try Task.checkCancellation()
                guard previewWire === socket else { throw CancellationError() }
                if opening {
                    previewVideoID = videoID
                    let prefix = videoID == nil ? "S" : "V"
                    try await socket.send(.data(Data((prefix + command).utf8)))
                }
                let reply = try await socket.receive()
                try Task.checkCancellation()
                guard previewWire === socket else { throw CancellationError() }
                previewLast = ProcessInfo.processInfo.systemUptime
                switch reply {
                case .data(let bytes):
                    // 仅当下一轮仍持有本帧的基准时复用补丁链。挂起过久或丢失基准会重新订阅。
                    previewExpected = bytes.count > 12
                        ? String(command.prefix(9)) + String(decoding: bytes[3..<11], as: UTF8.self) : command
                    if bytes.count != 10 { try await socket.send(.data(Data([65]))) }
                    guard previewWire === socket, stream?.relayID == videoID else { throw CancellationError() }
                    if videoID != nil { stream?.relay = socket }
                    return (bytes, 200)
                case .string(let text):
                    closePreviewSocket()
                    let parts = text.split(separator: "|", maxSplits: 1, omittingEmptySubsequences: false)
                    if parts.count == 2, let code = Int(parts[0]) { return (Data(parts[1].utf8), code) }
                @unknown default: break
                }
                throw URLError(.badServerResponse)
            }, onCancel: {
                socket.cancel(with: .goingAway, reason: nil)
            })
        } catch {
            guard previewWire === socket else { throw CancellationError() }
            closePreviewSocket()
            try Task.checkCancellation()
            previewRetry = ProcessInfo.processInfo.systemUptime + (opening ? 10 : 1.2)
            return nil
        }
    }

    private var inputWire: URLSessionWebSocketTask?
    private var wireRoom: Connection?
    private var wireTime: TimeInterval = 0
    private var wireBusy = false
    private var wireRetry: TimeInterval = 0
    private func closeInputSocket() {
        inputWire?.cancel(with: .goingAway, reason: nil)
        inputWire = nil
        wireRoom = nil
    }

    // 只在握手失败、尚未写入时允许 HTTPS 接管。相同连接上始终只有一个在途输入。
    private func wireInput(_ room: Connection, _ payload: Data) async throws -> (Data, Int)? {
        let now = ProcessInfo.processInfo.systemUptime
        guard !wireBusy else { throw BoardError(boardString("上一次操作仍在确认。")) }
        guard now >= wireRetry else { return nil }
        wireBusy = true
        defer { wireBusy = false }
        if wireRoom?.base != room.base || wireRoom?.token != room.token || now - wireTime > 18 {
            closeInputSocket()
        }
        if inputWire == nil {
            guard let candidate = openPhotoSocket(room) else { return nil }
            inputWire = candidate
            wireRoom = room
            let timeout = Task {
                try? await Task.sleep(nanoseconds: 1_200_000_000)
                if !Task.isCancelled { candidate.cancel(with: .goingAway, reason: nil) }
            }
            defer { timeout.cancel() }
            do {
                guard case .string("photo1") = try await candidate.receive() else { throw URLError(.badServerResponse) }
            } catch {
                try Task.checkCancellation()
                guard inputWire === candidate else { throw CancellationError() }
                closeInputSocket()
                wireRetry = ProcessInfo.processInfo.systemUptime + 10
                return nil
            }
        }
        try Task.checkCancellation()
        guard let socket = inputWire, rooms.contains(where: { $0.base == room.base && $0.token == room.token }) else {
            throw CancellationError()
        }
        let timeout = Task {
            try? await Task.sleep(nanoseconds: 3_000_000_000)
            if !Task.isCancelled { socket.cancel(with: .goingAway, reason: nil) }
        }
        defer { timeout.cancel() }
        do {
            try await socket.send(.data(payload))
            guard case .string(let response) = try await socket.receive(), inputWire === socket,
                  response.dropFirst(3).first == "|", let code = Int(response.prefix(3)) else {
                throw URLError(.badServerResponse)
            }
            wireTime = ProcessInfo.processInfo.systemUptime
            return (Data(response.dropFirst(4).utf8), code)
        } catch {
            closeInputSocket()
            throw BoardError(boardString("未收到白板确认，请先查看状态。"))
        }
    }

    func openPhotoSocket(_ room: Connection) -> URLSessionWebSocketTask? {
        guard room.base.scheme == "https",
              var components = URLComponents(url: room.base.appendingPathComponent("api").appendingPathComponent("photo-ws"),
                                             resolvingAgainstBaseURL: false) else { return nil }
        components.scheme = "wss"
        guard let url = components.url else { return nil }
        var request = URLRequest(url: url, timeoutInterval: 4)
        request.setValue(room.token, forHTTPHeaderField: "X-Board-Key")
        let socket = network.webSocketTask(with: request)
        socket.maximumMessageSize = 1_572_880
        socket.resume()
        return socket
    }

    func previewFrame(for room: Connection, hash: String?, original: Bool, previous: UIImage?, stream: LanPreview?, control: Bool) async throws -> PreviewFrame {
        let remote = room.base.scheme == "https"
        if remote {
            let hash = hash ?? "00000000"
            let command = (original ? "hdframe5|" : "hdframe4|") + hash
            let data: Data
            if let stream, let grant = await localRoute(for: room),
               let frame = try await stream.next(grant, control: control, request: command) {
                guard localRoutes[room.base] === grant, grant.expires > ProcessInfo.processInfo.systemUptime else {
                    stream.close()
                    throw CancellationError()
                }
                data = frame
            } else {
                if stream?.active == true { stream?.close() }
                try Task.checkCancellation()
                data = try await exchange(room, "plan", command, observing: true, preview: true, canvas: stream)
            }
            if data == Data("F3|same".utf8) { return .unchanged }
            if data == Data("F3|stopped".utf8) { return .stopped }
            guard data.starts(with: "F3|".utf8) else { throw PreviewFailure.invalidFrame }
            guard data.count > 12, data.count - 12 <= 1572864, data[11] == 124 else {
                throw PreviewFailure.invalidFrame
            }
            let bytes = data[3..<11]
            guard bytes.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { throw PreviewFailure.invalidFrame }
            let next = String(decoding: bytes, as: UTF8.self)
            if let stream, data.count > 22, data[12] == 86, data[13] == 49 {
                guard next == "00000000" else { throw PreviewFailure.invalidFrame }
                let direct = stream.active
                let image = try await stream.image(data)
                let current = direct ? stream.matches(localRoutes[room.base]) :
                    (stream.relay != nil && stream.relay === previewWire && previewVideoID == stream.relayID)
                guard current else { stream.close(); throw CancellationError() }
                return .image(image, hash: next)
            }
            stream?.finishVideo()
            if data.count > 22, data[12] == 68, data[13] == 49 {
                func word(_ i: Int) -> Int { Int(data[i]) | (Int(data[i + 1]) << 8) }
                let x = word(14), y = word(16)
                guard hash != "00000000", let pixels = previous?.cgImage, pixels.width == word(18), pixels.height == word(20),
                      let patch = decodePreviewJPEG(Data(data.dropFirst(22)), original: original),
                      let crop = patch.cgImage, x + crop.width <= pixels.width, y + crop.height <= pixels.height
                else { throw PreviewFailure.invalidFrame }
                return .patch(patch, CGPoint(x: x, y: y), next)
            }
            guard let image = decodePreviewJPEG(Data(data.dropFirst(12)), original: original) else { throw PreviewFailure.invalidFrame }
            return .image(image, hash: next)
        }

        let data = try await exchange(room, "plan", "display", observing: true, preview: true)
        if data == Data("F1|idle".utf8) { return .idle }
        let prefix = "F1|/9j/"
        guard data.count <= 2097155, data.starts(with: prefix.utf8),
              let jpeg = Data(base64Encoded: Data(data.dropFirst(3))),
              let image = UIImage(data: jpeg) else { throw PreviewFailure.invalidFrame }
        return .image(image, hash: nil)
    }

    private func decodePreviewJPEG(_ data: Data, original: Bool) -> UIImage? {
        guard let source = CGImageSourceCreateWithData(data as CFData, nil),
              let properties = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [String: Any],
              let width = properties[kCGImagePropertyPixelWidth as String] as? Int,
              let height = properties[kCGImagePropertyPixelHeight as String] as? Int else { return nil }
        let limit = original ? 8192 : 1920
        guard (1...limit).contains(width), (1...limit).contains(height), width * height <= 9_000_000 else { return nil }
        return UIImage(data: data)
    }

    private func exchange(_ board: Connection, _ action: String, _ text: String, revision: Int? = nil,
                          payload: Data? = nil, channel: String = "api", observing: Bool,
                          preview: Bool = false, allowLocal: Bool = true, canvas: LanPreview? = nil) async throws -> Data {
        let interactive = action == "scene" && payload?.first == 77
        if allowLocal, channel == "api", board.base.scheme == "https" {
            let localRevision = revision.map { $0 >= LocalBoardRoute.revisionBase } ?? false
            let body = payload ?? Data(text.utf8)
            let isUpload = action == "scene" && body.first == 85
            let eligible = localRevision || (revision == nil && [
                "status", "plan", "scene", "addtask", "hide", "receiptdetails"
            ].contains(action))
            if eligible {
                if let grant = await localRoute(for: board, cachedOnly: interactive), let address = grant.address {
                    let route = action == "receiptdetails" ? "plan" : action
                    let localBody = action == "receiptdetails" ? Data("receipts2".utf8) : body
                    let localRev = revision.map { $0 - LocalBoardRoute.revisionBase }
                    let result: (Data, Int)?
                    do {
                        result = try await grant.exchange(using: interactive ? localInputNetwork : localNetwork, address: address, action: route,
                                                          body: localBody, revision: localRev, timeout: interactive ? 2 : (observing ? 3 : 10))
                    } catch {
                        try Task.checkCancellation()
                        // 过期请求的失败不能清除后来建立的直连。
                        if localRoutes[board.base] === grant { invalidateLocalRoute(board) }
                        if action != "status" && !preview && !isUpload {
                            throw BoardError(boardString("局域网连接已失效。请重试。"))
                        }
                        result = nil
                    }
                    if let (data, code) = result {
                        canvas?.leaveRelay()
                        if code == 200 { return action == "status" || action == "scene" ? advanceLocalRevision(data) : data }
                        if interactive {
                            // LAN 和学校通道必须保留相同的拒绝原因，不要把系统拒绝一律显示成网络异常。
                            if code == 503 && data == Data("input-blocked".utf8) {
                                throw BoardError(boardString("Windows 拒绝了这次操作。请检查白板是否处于锁屏或管理员窗口。"))
                            }
                            if data == Data("expired".utf8) {
                                throw BoardError(boardString("操作已过期，请核对画面后重试。"))
                            }
                        }
                        if isUpload { throw TransferReplyError(code: code, reply: String(decoding: data, as: UTF8.self)) }
                        if preview && code == 403 { throw PreviewFailure.denied }
                        if code == 403 && data == Data("remote-stopped".utf8) {
                            throw BoardError(boardString("白板端已停止远程桌面操控。"))
                        }
                        if action == "receiptdetails" && (code == 400 || code == 404) {
                            throw DetailedPlaybackHistoryUnavailable()
                        }
                        throw BoardError(code == 409 ? boardString("画面刚刚改变，请再点一次。") :
                                         boardString("白板未能完成操作，请重试。"))
                    }
                }
                if localRevision { throw BoardError(boardString("局域网连接已失效。请重试。")) }
            }
        }
        let url = board.base.appendingPathComponent(channel).appendingPathComponent(action)
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: interactive ? 4 : action == "chatmedia" ? 180 : action == "inboximage" ? 90 : (action.hasPrefix("file") || action.hasPrefix("chatmedia")) ? 45 : observing ? (action == "scene" ? 10 : 4) : 20)
        req.httpMethod = "POST"
        req.httpBody = payload ?? Data(text.utf8)
        req.setValue("1", forHTTPHeaderField: "X-Board-Client")
        req.setValue(payload == nil ? "text/plain; charset=utf-8" : "application/octet-stream", forHTTPHeaderField: "Content-Type")
        if !board.token.isEmpty { req.setValue(board.token, forHTTPHeaderField: "X-Board-Key") }
        if let revision { req.setValue(String(revision), forHTTPHeaderField: "X-Board-Revision") }
        try Task.checkCancellation()
        let data: Data
        let code: Int?
        if preview, action == "plan", text.hasPrefix("hdframe"), text.utf8.count == 17,
           let reply = try await wirePreview(board, text, stream: canvas) {
            data = reply.0
            code = reply.1
        } else if interactive, let payload, let reply = try await wireInput(board, payload) {
            data = reply.0
            code = reply.1
        } else {
            canvas?.leaveRelay()
            let result = try await (interactive ? inputNetwork : network).data(for: req)
            data = result.0
            code = (result.1 as? HTTPURLResponse)?.statusCode
        }
        try Task.checkCancellation()
        if code == 200 { return data }
        if preview && code == 403 { throw PreviewFailure.denied }
        let reply = String(decoding: data, as: UTF8.self)
        if interactive && reply == "expired" {
            throw BoardError(boardString("操作已过期，请核对画面后重试。"))
        }
        if action == "scene", payload?.first == 85, let code {
            throw TransferReplyError(code: code, reply: reply)
        }
        if (code == 400 || code == 404) && (action == "receiptdetails" || (action == "plan" && (text == "receipts2" || text.hasPrefix("receipts2|")))) {
            throw DetailedPlaybackHistoryUnavailable()
        }
        switch code {
        case 400 where reply == "file-name": throw BoardError(boardString("文件名不适用于 Windows，请重命名后再发送。"))
        case 409 where reply == "file-busy": throw BoardError(boardString("这个教室还有文件等待保存，请稍后重试。"))
        case 404 where reply == "source-missing": throw InboxReplySourceExpired()
        case 404 where action == "replydisplay": throw BoardError(boardString("请先更新学校服务器，以记录全屏回复。"))
        case 409 where reply == "reply-in-progress": throw BoardError(boardString("正在等待白板确认，请稍后查看回复记录。"))
        case 503 where reply == "reply-record": throw BoardError(boardString("白板已展示，回复记录暂未保存。"))
        case 404 where action == "filebegin":
            throw BoardError(board.base.scheme == "https" ? boardString("学校服务器需要更新后才能发送文件。") :
                             boardString("请更新白板程序后再走局域网发送文件。"))
        case 404 where action == "filestatus": throw BoardError(boardString("服务器已没有这条送达记录，请到白板下载文件夹核对。"))
        case 404 where action == "chatmediabegin": throw BoardError(boardString("学校服务器需要升级后才能收发语音、图片和文件。"))
        case 413 where reply == "chatmedia-size": throw BoardError(boardString("附件大小超出限制。"))
        case 415 where reply == "image-type" || reply == "voice-type": throw BoardError(boardString("不支持该图片或语音格式。"))
        case 403 where reply == "reply-not-owner": throw BoardError(boardString("只能撤回本人发送的消息。"))
        case 409 where reply == "recall-expired": throw BoardError(boardString("发送已超过 3 分钟，无法撤回。"))
        case 404 where reply == "reply-missing": throw BoardError(boardString("这条消息已被撤回或清空。"))
        case 404 where action == "replyrecall": throw BoardError(boardString("学校服务器需要升级后才能撤回消息。"))
        case 403 where reply == "remote-stopped":
            throw BoardError(boardString("白板端已停止远程桌面操控。"))
        case 403:
            // 迟到的拒绝响应不能注销已重新登录的同一教室。
            if !observing && action != "pair" {
                let retained = rooms.filter { $0.base != board.base || $0.token != board.token }
                if retained.count != rooms.count && StoredBoard.save(retained, removed: removed, aliases: aliases) {
                    rooms = retained
                    if connection?.base == board.base && connection?.token == board.token {
                        choose(nil)
                        address = board.base.absoluteString
                    }
                }
            }
            if board.base.scheme == "https" { throw BoardError(boardString("登录失效或教室授权已撤销，请重新登录。")) }
            throw BoardError(action == "pair" ? boardString("配对码有误，请核对 8 位数字。") : boardString("接收端的配对已失效，请重新配对。"))
        case 409 where reply == "quiet": throw BoardError(boardString("教室处于免打扰时段。"))
        case 409 where reply == "plan-changed": throw BoardError(boardString("其他教师刚修改了队列或设置，请刷新后重试。"))
        case 409: throw BoardError(boardString("画面刚刚改变，请再点一次。"))
        case 429: throw BoardError(boardString("配对尝试太多，请稍后再试。"))
        case 503 where reply == "offline": throw BoardError(boardString("本教室白板离线，消息未发送。"))
        case 503 where reply == "unconfirmed": throw BoardError(boardString("未收到白板确认，请先查看状态。"))
        case 503 where reply == "input-blocked": throw BoardError(boardString("Windows 拒绝了这次操作。请检查白板是否处于锁屏或管理员窗口。"))
        case 503 where reply == "sound": throw BoardError(boardString("请在 Windows 声音设置中选择白板扬声器或 HDMI 输出。"))
        case 503 where reply == "voice": throw BoardError(boardString("请在白板点“测试中文朗读”，检查是否安装了中文文本转语音。"))
        default: throw BoardError(boardString("白板未能完成操作，请重试。"))
        }
    }

    private func perform(_ work: @escaping @MainActor () async throws -> String) {
        operation?.cancel()
        generation += 1
        let id = generation
        busy = true
        operation = Task {
            do {
                let result = try await work()
                if id == generation {
                    status = result
                    statusTone = result == boardString("已加入有效期队列。") ? .progress : .success
                }
            } catch {
                if id == generation {
                    status = (error as? BoardError)?.message ?? boardString("无法连接当前教室，请检查服务器地址、手机网络和电脑接收端。")
                    statusTone = .error
                }
            }
            if id == generation { busy = false; operation = nil }
        }
    }

    private func parseRooms(_ rows: String, origin: URL, token: String) -> [Connection] {
        return rows.split(separator: "\n").compactMap { row -> Connection? in
            let fields = row.split(separator: "\t", maxSplits: 1)
            guard fields.count == 2, String(fields[0]).range(of: "^[a-z0-9][a-z0-9-]{0,30}$", options: .regularExpression) != nil else { return nil }
            let base = origin.appendingPathComponent("b").appendingPathComponent(String(fields[0]))
            return Connection(base: base, pin: "", token: token, name: String(fields[1]), alias: aliases[base.absoluteString])
        }
    }

    // nil means a legacy server. A failed request must not advance any cursors.
    private var retryInboxHeads: [URL: Date] = [:]
    // 旧服务返回 404 时暂时跳过汇总接口。其他网络错误不能当作空收件箱，否则会丢失补读位置。
    func inboxHeads(for room: Connection) async throws -> [String: Int64]? {
        guard let origin = room.serverOrigin, (retryInboxHeads[origin] ?? .distantPast) <= Date() else { return nil }
        var request = URLRequest(url: origin.appendingPathComponent("account/inbox-heads"), timeoutInterval: 4)
        request.httpMethod = "POST"
        request.setValue("1", forHTTPHeaderField: "X-Board-Client")
        request.setValue(room.token, forHTTPHeaderField: "X-Board-Key")
        let (data, response) = try await network.data(for: request)
        try Task.checkCancellation()
        let code = (response as? HTTPURLResponse)?.statusCode
        if code == 404 {
            retryInboxHeads[origin] = Date().addingTimeInterval(300)
            return nil
        }
        guard code == 200 else { throw BoardError(boardString("无法读取授权教室。")) }
        var heads: [String: Int64] = [:]
        for row in String(decoding: data, as: UTF8.self).split(separator: "\n") {
            let fields = row.split(separator: "\t")
            guard fields.count == 2, let seq = Int64(fields[1]), seq >= 0 else { return nil }
            heads[String(fields[0])] = seq
        }
        return heads
    }

    // 即使本机没有保存任何班级，也能从学校账号读取全部授权班级。
    struct RoomState {
        let source: Connection
        let stamp: String
        let online: Bool
    }

    // 一次请求读取授权列表、双向消息摘要和在线租约。格式错误不能当成撤权。
    func roomStates(origin: URL, token: String) async throws -> [RoomState] {
        let raw = try await accountExchange(origin: origin, token: token, action: "room-state")
        var rows: [RoomState] = []
        for line in raw.split(separator: "\n") {
            let fields = line.split(separator: "\t", omittingEmptySubsequences: false)
            guard fields.count == 4, fields[3] == "0" || fields[3] == "1",
                  let room = parseRooms(String(fields[0]) + "\t" + String(fields[1]), origin: origin, token: token).first
            else { throw BoardError(boardString("无法读取授权教室。")) }
            rows.append(RoomState(source: room, stamp: String(fields[2]), online: fields[3] == "1"))
        }
        return rows
    }

    func chatStates(_ room: Connection) async throws -> [RoomState] {
        guard let origin = room.serverOrigin else { throw CancellationError() }
        let result = try await roomStates(origin: origin, token: room.token)
        try Task.checkCancellation()
        guard rooms.contains(where: { $0.token == room.token && $0.serverOrigin == origin }) else { throw CancellationError() }
        let index = chatIndex(room.token)
        let old = Set(UserDefaults.standard.stringArray(forKey: index) ?? [])
        let keys = old.union(result.map { $0.source.inboxKey })
        if keys != old { UserDefaults.standard.set(Array(keys), forKey: index) }
        return result
    }

    func inboxRooms(for room: Connection) async throws -> [Connection] {
        let origin = room.base.deletingLastPathComponent().deletingLastPathComponent()
        var req = URLRequest(url: origin.appendingPathComponent("account/rooms"))
        req.httpMethod = "POST"
        req.setValue("1", forHTTPHeaderField: "X-Board-Client")
        req.setValue(room.token, forHTTPHeaderField: "X-Board-Key")
        let (data, response) = try await network.data(for: req)
        guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw BoardError(boardString("无法读取授权教室。")) }
        return parseRooms(String(decoding: data, as: UTF8.self), origin: origin, token: room.token)
    }

    // 判断汇总结果中是否出现本机尚未收录且未被手动移除的新授权教室。
    func hasNewAuthorizedRooms(in heads: [String: Int64], for source: Connection) -> Bool {
        guard let origin = source.serverOrigin else { return false }
        let existing = Set(rooms.map(\.base))
        return heads.keys.contains { id in
            let url = origin.appendingPathComponent("b").appendingPathComponent(id)
            return !existing.contains(url) && !removed.contains(url)
        }
    }

    // 自动增量追加学校账号新授权的教室，不切换当前班级、不恢复本机已手动移除的班级。
    func syncNewAuthorizedRooms(for source: Connection) async {
        guard source.roomId != nil, !source.token.isEmpty else { return }
        // 请求期间可能已退出或切换账号。只允许仍在本机的同一学校会话写回，不能恢复旧凭据。
        guard let allowed = try? await inboxRooms(for: source), !Task.isCancelled,
              rooms.contains(where: { $0.serverOrigin == source.serverOrigin && $0.token == source.token }) else { return }
        let existing = Set(rooms.map(\.base))
        let additions = allowed.filter { !existing.contains($0.base) && !removed.contains($0.base) }
        guard !additions.isEmpty else { return }
        let updated = rooms + additions
        guard StoredBoard.save(updated, removed: removed, aliases: aliases) else { return }
        rooms = updated
    }

    // 回到前台时按学校会话逐一检查并增量同步新增授权教室。
    func syncAllAuthorizedRooms() async {
        let schoolRooms = rooms.filter { $0.roomId != nil && !$0.token.isEmpty }
        let groups = Dictionary(grouping: schoolRooms) { [$0.serverOrigin?.absoluteString ?? "", $0.token] }
        for group in groups.values {
            guard !Task.isCancelled, let source = group.first else { return }
            await syncNewAuthorizedRooms(for: source)
        }
    }

    private func loginToServer(_ entered: Connection, register: Bool = false) async throws -> String {
        guard var components = URLComponents(url: entered.base, resolvingAgainstBaseURL: false) else { throw BoardError(boardString("地址无效。")) }
        components.path = ""
        guard let origin = components.url else { throw BoardError(boardString("地址无效。")) }
        func exchange(_ action: String, _ body: String, _ token: String = "") async throws -> String {
            var req = URLRequest(url: origin.appendingPathComponent("account").appendingPathComponent(action))
            req.timeoutInterval = 20
            req.httpMethod = "POST"
            req.httpBody = Data(body.utf8)
            req.setValue("1", forHTTPHeaderField: "X-Board-Client")
            req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
            if !token.isEmpty { req.setValue(token, forHTTPHeaderField: "X-Board-Key") }
            let (data, response) = try await network.data(for: req)
            let statusCode = (response as? HTTPURLResponse)?.statusCode ?? 0
            let text = String(decoding: data, as: UTF8.self)
            guard statusCode == 200 else {
                if register {
                    if statusCode == 409 || text == "exists" { throw BoardError(boardString("该教师账号已被占用，请更换账号名。")) }
                    if statusCode == 429 || text == "wait" { throw BoardError(boardString("操作过于频繁，请稍后再试。")) }
                    if statusCode == 400 || text == "invalid" { throw BoardError(boardString("账号需为 1–31 位小写字母、数字或连字符（不能为 admin），密码至少 10 位。")) }
                    throw BoardError(boardString("注册失败，请检查服务器地址或稍后重试。"))
                }
                throw BoardError(boardString("登录失败，请核对账号、密码或稍后重试。"))
            }
            return text
        }
        let rawUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedUser = register ? rawUser.lowercased() : rawUser
        if register {
            guard normalizedUser.range(of: "^[a-z0-9][a-z0-9-]{0,30}$", options: .regularExpression) != nil, normalizedUser != "admin" else {
                throw BoardError(boardString("账号需为 1–31 位小写字母、数字或连字符，不能使用 admin。"))
            }
            guard password.unicodeScalars.count >= 10, password.utf8.count <= 128 else {
                throw BoardError(boardString("密码至少 10 位且不超过 128 字节。"))
            }
            guard password == confirmPassword else {
                throw BoardError(boardString("两次输入的密码不一致。"))
            }
        }
        let safe = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")
        guard let user = normalizedUser.addingPercentEncoding(withAllowedCharacters: safe),
              let secret = password.addingPercentEncoding(withAllowedCharacters: safe) else { throw BoardError(boardString("账号或密码无效。")) }
        let token = try await exchange(register ? "register" : "login", "user="+user+"&password="+secret)
        guard token.range(of: "^[0-9a-f]{32}$", options: .regularExpression) != nil else { throw BoardError(boardString("登录响应无效。")) }
        username = normalizedUser
        password = ""
        confirmPassword = ""
        try saveSchoolSession(user: normalizedUser, origin: origin, token: token)
        Task { await self.refreshAccountInfo() }
        if register {
            registeringTeacher = false
            return boardString("教师账号已注册，可在左上角「设置 → 账户管理」或「教师管理台」添加新教室。")
        }
        let rows = try await exchange("rooms", "", token)
        let allowed = parseRooms(rows, origin: origin, token: token)
        guard !allowed.isEmpty else { throw BoardError(boardString("已登录教师账号，当前尚无教室。可在左上角「设置 → 账户管理」直接添加新教室。")) }
        let explicit = entered.base.path.hasPrefix("/b/")
        if explicit && !allowed.contains(where: { $0.base == entered.base }) { throw BoardError(boardString("账号没有这间教室的权限。")) }
        let visible = allowed.filter { !removed.contains($0.base) || (explicit && $0.base == entered.base) }
        let previous = UserDefaults.standard.string(forKey: "classboard.active")
        let selected = explicit ? visible.first { $0.base == entered.base } : (visible.first { $0.base.absoluteString == previous } ?? visible.first)
        if explicit { removed.remove(entered.base) }
        rooms.removeAll { $0.base.scheme == "https" && $0.base.host == origin.host && ($0.base.port ?? 443) == (origin.port ?? 443) }
        rooms.append(contentsOf: visible)
        choose(selected)
        let saved = StoredBoard.save(rooms, removed: removed, aliases: aliases)
        if selected == nil { return boardString("已移除本服务器的班级。可在「设置 → 账户管理」添加或恢复班级。") }
        return saved ? boardString("已登录，授权教室已载入。") : boardString("已登录，本次连接可用。")
    }
    func scanned(_ result: Result<String, BoardError>) {
        do {
            let raw = try result.get()
            guard raw.hasPrefix("https://") || raw.hasPrefix("http://") else { throw BoardError(boardString("请扫描白板接收端显示的教室二维码。")) }
            let target = try Connection.parse(raw, pin: "")
            if let saved = rooms.first(where: { $0.base == target.base && (target.base.scheme == "https" || $0.pin == target.pin) }) {
                choose(saved)
                status = boardString("已切换到扫描的教室。")
            } else {
                choose(nil)
                address = target.base.absoluteString
                pin = target.pin
                status = target.base.scheme == "https" ? boardString("已识别教室地址，请输入手机账号和密码。") : boardString("已识别地址和配对码，请点连接。")
            }
        } catch { status = (error as? BoardError)?.message ?? boardString("未能识别白板二维码。") }
    }

    func pair() {
        perform {
            var board = try Connection.parse(self.address, pin: self.pin)
            if board.base.scheme == "https" { return try await self.loginToServer(board, register: self.registeringTeacher) }
            board.token = try await self.call(board, "pair", board.pin)
            guard board.token.utf8.count == 32,
                  board.token.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
                throw BoardError(boardString("未收到有效配对确认。"))
            }
            if !self.nickname.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { board.name = self.nickname }
            board.alias = self.aliases[board.base.absoluteString]
            self.rooms.removeAll { $0.base == board.base }; self.rooms.append(board)
            self.choose(board)
            return StoredBoard.save(self.rooms, removed: self.removed, aliases: self.aliases) ? boardString("已配对。") : boardString("已配对，本次连接可用。")
        }
    }

    // 上传编号标识同一次投递。切换传输路径后按白板确认的位置续传，避免重复展示。
    private func uploadMedia(_ room: Connection, type: UInt8, payload: Data) async throws {
        guard !payload.isEmpty, payload.count <= 64 * 1024 * 1024 else {
            throw BoardError(boardString("白板未能完成操作，请重试。"))
        }
        var id = UUID().uuid
        let identifier = withUnsafeBytes(of: &id) { Data($0) }
        func packet(_ phase: UInt8, _ offset: Int, _ length: Int) -> Data {
            var data = Data([85, phase, type]) + identifier
            for count in [payload.count, offset] {
                var wire = UInt32(count).littleEndian
                withUnsafeBytes(of: &wire) { data.append(contentsOf: $0) }
            }
            if length > 0 { data.append(payload.subdata(in: offset..<offset+length)) }
            return data
        }
        func send(_ data: Data) async throws -> (Int, Bool) {
            let until = ProcessInfo.processInfo.systemUptime + 45
            var delay = 500_000_000 as UInt64
            while true {
                do {
                    guard rooms.contains(where: { $0.base == room.base && $0.token == room.token }) else {
                        throw CancellationError()
                    }
                    let reply = try await call(room, "scene", payload: data, observing: true)
                    let parts = reply.split(separator: "|")
                    guard parts.count == 2, parts[0] == "U1" || parts[0] == "U2",
                          let offset = Int(parts[1]), (0...payload.count).contains(offset) else {
                        throw TransferReplyError(code: 400, reply: "upload")
                    }
                    return (offset, parts[0] == "U2")
                } catch {
                    try Task.checkCancellation()
                    if error is CancellationError { throw error }
                    if let rejection = error as? TransferReplyError, !rejection.retryable { throw error }
                    guard ProcessInfo.processInfo.systemUptime < until else { throw error }
                    try await Task.sleep(nanoseconds: delay)
                    delay = min(delay * 2, 3_000_000_000)
                }
            }
        }
        var (offset, done) = try await send(packet(66, 0, 0))
        while !done && offset < payload.count {
            let slice = min(256 * 1024, payload.count - offset)
            let (next, finished) = try await send(packet(68, offset, slice))
            guard next > offset else { throw TransferReplyError(code: 400, reply: "upload") }
            offset = next
            done = finished
        }
        guard done, offset == payload.count else { throw TransferReplyError(code: 400, reply: "upload") }
    }

    func deliver(_ room: Connection, _ action: String, _ payload: Data) async throws {
        let type: UInt8? = action == "photo" ? 80 : action == "audio" ? 65 :
            action == "scene" && payload.first == 86 ? payload.first : nil
        if let type {
            let capability = try? await call(room, "uploadfeatures", observing: true, allowLocal: false)
            try Task.checkCancellation()
            if capability == "B1|upload1" {
                try await uploadMedia(room, type: type, payload: payload)
                return
            }
        }
        let state = try await call(room, "status", allowLocal: action != "replydisplay").components(separatedBy: "|")
        guard state.count == 2, let revision = Int(state[1]) else { throw BoardError(boardString("白板状态无效。")) }
        guard state[0] != "offline" else { throw BoardError(boardString("白板当前离线。")) }
        _ = try await call(room,action,revision:revision,payload:payload)
    }

    func submit(_ room: Connection, action: String, payload: Data) async throws -> String {
        if expiry > 0 && room.base.scheme == "https" {
            _ = try await call(room,action,revision:expiry,payload:payload,channel:"later")
            return boardString("已加入有效期队列。")
        }
        try await deliver(room,action,payload)
        return boardString("白板已确认接收。")
    }

    // 初次读取只建立基线。确认发布新问题后重置基线，重复提问也可以再次提醒。
    private var feedbackHistory: [String: String] = [:]
    @Published private(set) var feedbackGeneration = 0

    // 题号和选项编号独立于显示文案，首次轮询建立基线，等待和超时不提醒。
    func observeAnswer(_ packet: String, room: Connection) -> String? {
        let fields = packet.split(separator: "|", maxSplits: 3, omittingEmptySubsequences: false)
        guard fields.count == 4, fields[0] == "B2", ["0", "1", "2"].contains(String(fields[2])) else { return nil }
        let text = String(fields[3])
        let answered = fields[2] != "0"
        let event = answered ? String(fields[1]) : ""
        let previous = feedbackHistory.updateValue(event, forKey: room.inboxKey)
        guard let previous, answered, previous != event else { return text }
        reportStatus(boardString("收到白板反馈"), tone: .success)
        // 异步作答不是按钮触感。按题号只请求一次系统振动，尊重设备的振动设置。
        if CHHapticEngine.capabilitiesForHardware().supportsHaptics {
            AudioServicesPlaySystemSound(kSystemSoundID_Vibrate)
        } else {
            AudioServicesPlaySystemSound(1057)
        }
        return text
    }

    func quickNotice(_ hold:Int,_ ask:Bool,_ read:Bool,_ first:String,_ second:String,_ customSeconds:Int = 0) {
        guard let room=connection else{return}
        let value=text.trimmingCharacters(in:.whitespacesAndNewlines)
        guard !value.isEmpty,value.utf16.count<=600,value.components(separatedBy:"\n").count<=16 else {status=boardString("请输入最多 600 字、16 行的文字");return}
        var a=first.trimmingCharacters(in:.whitespacesAndNewlines), b=second.trimmingCharacters(in:.whitespacesAndNewlines)
        if ask {
            if a.isEmpty && !b.isEmpty { a = b; b = "" }
            if a.isEmpty || max(a.utf16.count,b.utf16.count)>16 || (a+b).rangeOfCharacter(from:.controlCharacters) != nil {
                status=boardString("请至少填写一个单行选项，每项最多 16 字"); return
            }
            if !b.isEmpty && a == b {
                status=boardString("两个选项不能相同"); return
            }
        }
        let flag = (ask ? "2":"0") + (read ? "1":"0")
        let prefix: String
        if hold == 5 {
            let sec = max(1, min(86400, customSeconds))
            prefix = "QX" + flag + "\(sec)\n"
        } else {
            prefix = "Q" + String(hold) + flag
        }
        let data=Data((prefix+(ask ? a+"\n"+b+"\n":"")+value).utf8)
        perform {
            try await self.deliver(room,"scene",data)
            if ask {
                self.feedbackGeneration += 1
                self.feedbackHistory[room.inboxKey] = ""
            }
            return boardString("白板已确认展示")
        }
    }

    func send(read: Bool, count: Int = 0, scene: String? = nil) {
        guard let room = connection else { return }
        let message = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !message.isEmpty, message.utf16.count <= 600, message.components(separatedBy:"\n").count <= 16 else {
            status = boardString("请输入 1 至 600 个字符，最多 16 行。"); return
        }
        perform {
            if let scene {
                try await self.deliver(room,"scene",Data((scene+message).utf8))
                return boardString("白板已开始朗读。")
            }
            let action = read ? (count > 0 ? "readn" : "read") : "text"
            let content = (read && count > 0 ? String(count-1) : "") + message
            return try await self.submit(room,action:action,payload:Data(content.utf8))
        }
    }

    func sendShortcutText(_ text: String, to target: Connection, read: Bool) {
        guard !busy else { status = boardString("请等当前操作完成后再发送。"); return }
        guard let room = connection, room.base == target.base, room.token == target.token else {
            status = boardString("当前班级或连接已改变，请重新发起指令。")
            return
        }
        perform {
            try await self.deliver(room, read ? "read" : "text", Data(text.utf8))
            return boardString("白板已确认接收。")
        }
    }

    // 群发的目标集合在发起时确定。各班的在线状态和展示版本独立，不能复用第一个班的确认。
    func sendGroup(to selected: Set<URL>, stop: Bool, message: String, count: Int = 0) {
        let targets = rooms.filter { selected.contains($0.base) }
        let content = message.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !targets.isEmpty else { return }
        guard stop || (!content.isEmpty && content.utf16.count <= 600 && content.components(separatedBy: "\n").count <= 16) else {
            status = boardString("请输入 1 至 600 个字符，最多 16 行。"); return
        }
        perform {
            var results: [String] = []
            for room in targets {
                try Task.checkCancellation()
                do {
                    if stop { _ = try await self.call(room, "hide") }
                    else {
                        let value = try await self.call(room, "status")
                        if value.hasPrefix("offline|") { throw BoardError(boardString("离线")) }
                        let fields = value.split(separator: "|")
                        guard fields.count == 2, let rev = Int(fields[1]) else { throw BoardError(boardString("状态无效")) }
                        _ = try await self.call(room, count > 0 ? "readn" : "read", count > 0 ? String(count - 1) + content : content, revision: rev)
                    }
                    results.append(room.label + boardString(" · 已确认"))
                } catch { results.append(room.label + " · " + ((error as? BoardError)?.message ?? boardString("未收到确认"))) }
            }
            return results.joined(separator: "\n")
        }
    }

    func stop() {
        guard let board = connection else { return }
        perform { _ = try await self.call(board, "hide"); return boardString("已停止朗读并退出全屏。") }
    }


}

@MainActor private struct ClassroomAppGuard: View {
    @ObservedObject var board: BoardControl
    let room: Connection
    // 目录顺序与协议编号分开，含希沃白板与视频展台（19、20）与十个自定义槽位（7-10、13-18），停用 4 至 6。
    private let appIds = [0,1,2,3,11,19,20,7,8,9,10,13,14,15,16,17,18]
    private let apps = ["Chrome","Edge","QQ","微信","抖音","希沃白板","希沃视频展台","自定义 1","自定义 2","自定义 3","自定义 4","自定义 5","自定义 6","自定义 7","自定义 8","自定义 9","自定义 10"]
    private let actions = ["查询状态","加入限制","限制 10 分钟","限制 30 分钟","限制 45 分钟","限制 90 分钟","放行 5 分钟","放行 10 分钟","放行 30 分钟","解除限制","仅关闭一次","目录内仅允许此应用 45 分钟","解除全部应用限制"]
    private let codes = ["?","add","10","30","45","90","+5","+10","+30","0","now","!45","all"]
    @State private var slot = 0
    @State private var operation = 0
    @State private var busy = false
    @State private var confirm = false
    @State private var result = ""

    var body: some View {
        Section(boardString("应用管控")) {
            Picker(boardString("应用"), selection: $slot) {
                ForEach(apps.indices, id: \.self) { Text(boardString(apps[$0])).tag($0) }
            }
            Picker(boardString("操作"), selection: $operation) {
                ForEach(actions.indices, id: \.self) { Text(boardString(actions[$0])).tag($0) }
            }
            Text(boardString("正常关闭应用窗口，程序可能提示保存。")).font(.footnote)
            if codes[operation] == "add" { Text(boardString("重启后仍限制，直到手动解除。")).font(.footnote) }
            BoardRowButton(boardString("执行")) {
                if operation == 0 { apply() } else { confirm = true }
            }
            if busy { ProgressView() }
            if !result.isEmpty { Text(result).font(.footnote).monospacedDigit() }
        }
        .disabled(busy)
        .onChange(of: slot) { _ in invalidateResult() }
        .onChange(of: operation) { _ in invalidateResult() }
        .confirmationDialog(room.label + " · " + boardString(apps[slot]) + " · " + boardString(actions[operation]),
                            isPresented: $confirm, titleVisibility: .visible) {
            Button(boardString("执行")) { apply() }
        }
    }

    // 切换选项后旧请求可能才结束，不能回填提示或解除新请求的忙碌状态。
    @State private var requestID: UUID?

    private func invalidateResult() {
        requestID = nil
        result = ""
        confirm = false
        busy = false
    }

    private func apply() {
        guard !busy else { return }
        let id = UUID()
        requestID = id
        result = ""
        busy = true
        let app = boardString(apps[slot])
        let command = "apps|\(appIds[slot])|\(codes[operation])"
        Task {
            guard requestID == id else { return }
            defer { if requestID == id { busy = false; requestID = nil } }
            // 学校账号和在线设备租约缺一不可。超时后由教师查询，禁止自动重发。
            do {
                let raw = try await board.call(room, "plan", command, allowLocal: false)
                guard requestID == id else { return }
                let fields = raw.split(separator: "|")
                guard fields.count == 7, fields[1] == "apps" else { throw URLError(.badServerResponse) }
                let state = fields[2] == "-1" ? boardString("持续限制，直到手动解除") :
                    boardString("限制剩余 %@ 秒", String(fields[2]))
                result = app + " · " + state + "\n" + boardString("放行剩余 %@ 秒，窗口 %@，关闭请求 %@ 次",
                    String(fields[3]), String(fields[4]), String(fields[5]))
            } catch {
                guard requestID == id else { return }
                result = app + " · " + boardString("未确认，请查询应用状态。")
            }
        }
    }
}

@MainActor private struct RoomTools: View {
    @Environment(\.colorScheme) private var scheme
    @State private var tone: BoardNoticeTone = .progress
    @ObservedObject var board: BoardControl
    let room: Connection
    @AppStorage("teacher.timer.hours") private var hours = 0
    @AppStorage("teacher.timer.minutes") private var minutes = 3
    @AppStorage("teacher.timer.seconds") private var seconds = 0
    @AppStorage("teacher.timer.bell") private var bell = true
    @State private var timerExpanded = false
    @State private var sysVol: Double = 50
    @State private var sysVolLoaded = false
    @State private var sysVolDragging = false
    @State private var sysMuted = false
    @State private var sysVolSeq = 0
    @State private var start = Date()
    @State private var end = Date()
    @State private var note = ""
    @State private var busy = false
    /// 白板端倒计时协议 `K<0|1><秒数>` 接受 1~86400 秒（1 秒至 24 小时）；满 1 小时显示 HH:MM:SS。
    private var clampedHours: Int { min(24, max(0, hours)) }
    private var clampedMinutes: Int { clampedHours >= 24 ? 0 : min(59, max(0, minutes)) }
    private var clampedSeconds: Int { clampedHours >= 24 ? 0 : min(59, max(0, seconds)) }
    private var totalSeconds: Int { clampedHours * 3600 + clampedMinutes * 60 + clampedSeconds }
    private var durationLabel: String {
        clampedHours > 0
            ? String(format: "%02d:%02d:%02d", clampedHours, clampedMinutes, clampedSeconds)
            : String(format: "%02d:%02d", clampedMinutes, clampedSeconds)
    }
    var body: some View {
        Section(boardString("课堂工具")) {
            // 倒计时默认收起，避免三列滚轮占用课堂工具页首屏空间；点击标题行展开或收起。
            DisclosureGroup(isExpanded: $timerExpanded) {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach([60, 180, 300, 600, 900, 3600, 86400], id: \.self) { preset in
                            let active = totalSeconds == preset
                            let label = preset >= 3600
                                ? boardString("%d 小时", preset / 3600)
                                : boardString("%d 分钟", preset / 60)
                            Button(label) {
                                hours = preset / 3600
                                minutes = (preset % 3600) / 60
                                seconds = 0
                            }
                            .buttonStyle(.bordered)
                            .tint(active ? .accentColor : .secondary)
                            .controlSize(.small)
                        }
                    }
                }
                // 三列原生滚轮拨动时/分/秒；选满 24 小时时锁定分、秒为 0，确保总时长不超过 86400 秒。
                HStack(spacing: 0) {
                    Picker(boardString("时"), selection: Binding(
                        get: { clampedHours },
                        set: { v in
                            hours = min(24, max(0, v))
                            if hours >= 24 { minutes = 0; seconds = 0 }
                        }
                    )) {
                        ForEach(0...24, id: \.self) { h in
                            Text("\(h) \(boardString("时"))").monospacedDigit().tag(h)
                        }
                    }
                    .pickerStyle(.wheel)
                    .frame(maxWidth: .infinity)
                    .clipped()

                    Picker(boardString("分"), selection: Binding(
                        get: { clampedMinutes },
                        set: { v in minutes = clampedHours >= 24 ? 0 : min(59, max(0, v)) }
                    )) {
                        ForEach(0...59, id: \.self) { m in
                            Text("\(m) \(boardString("分"))").monospacedDigit().tag(m)
                        }
                    }
                    .pickerStyle(.wheel)
                    .frame(maxWidth: .infinity)
                    .clipped()
                    .disabled(clampedHours >= 24)
                    .opacity(clampedHours >= 24 ? 0.38 : 1)

                    Picker(boardString("秒"), selection: Binding(
                        get: { clampedSeconds },
                        set: { v in seconds = clampedHours >= 24 ? 0 : min(59, max(0, v)) }
                    )) {
                        ForEach(0...59, id: \.self) { s in
                            Text("\(s) \(boardString("秒"))").monospacedDigit().tag(s)
                        }
                    }
                    .pickerStyle(.wheel)
                    .frame(maxWidth: .infinity)
                    .clipped()
                    .disabled(clampedHours >= 24)
                    .opacity(clampedHours >= 24 ? 0.38 : 1)
                }
                .frame(height: 150)
                Toggle(boardString("结束时响铃"), isOn: $bell)
                BoardRowButton(boardString("开始倒计时")) {
                    let sec = totalSeconds
                    guard sec >= 1 && sec <= 86400 else {
                        report(boardString("倒计时时长需在 1 秒至 24 小时之间。"), .error)
                        return
                    }
                    scene("K" + (bell ? "1" : "0") + String(sec))
                }
                BoardRowButton(boardString("暂停 / 继续")) { scene("KP") }
                BoardRowButton(boardString("加一分钟")) { scene("KA") }
                BoardRowButton(boardString("取消倒计时")) { scene("KC") }
            } label: {
                HStack {
                    Text(boardString("倒计时"))
                    Spacer()
                    Text(durationLabel).font(.title3.weight(.semibold)).monospacedDigit()
                        .foregroundStyle(.secondary)
                }
            }
            BoardRowButton(boardString("测试白板中文语音")) { scene("I同学们好，这是课堂白板中文试音。") }
        }.disabled(busy)
        if room.base.scheme == "https" {
            ClassroomAppGuard(board: board, room: room).id(room.inboxKey)
        }
        Section(boardString("白板系统音量")) {
            HStack {
                Text((sysVolLoaded || sysVolDragging) ? "\(Int(sysVol.rounded()))%" + (sysMuted && !sysVolDragging ? boardString("（静音）") : "") : "--%")
                    .monospacedDigit().frame(minWidth: 72, alignment: .leading)
                Slider(value: $sysVol, in: 0...100, step: 1, onEditingChanged: { editing in
                    sysVolDragging = editing
                    if !editing { runSysVol("sysvol|\(Int(sysVol.rounded()))") }
                })
                .accessibilityLabel(boardString("白板系统音量"))
            }
            // SwiftUI Form 内同一 HStack 放置多个 Button 时必须显式指定独立 buttonStyle，防止整行点击同时触发全部按钮。
            HStack(spacing: 12) {
                Button(boardString("读取")) { runSysVol("sysvol") }
                    .buttonStyle(.bordered)
                Spacer()
                Button(sysMuted ? boardString("取消静音") : boardString("静音")) {
                    runSysVol("sysvol|mute|\(sysMuted ? 0 : 1)")
                }
                .buttonStyle(.bordered)
            }
        }
        .disabled(busy)
        // 切换教室时重置音量缓存并递增序号，丢弃旧教室尚未返回的异步响应。
        .onChange(of: room.base) { _ in
            sysVolSeq += 1
            sysVolLoaded = false
            sysVolDragging = false
            sysMuted = false
            sysVol = 50
            busy = false
        }
        if room.base.scheme == "https" {
            Section(boardString("免打扰（手机当地时间）")) {
                BoardRowButton(boardString("立即开启免打扰")) { quiet("now") }
                DatePicker(boardString("开始"),selection:$start,displayedComponents:.hourAndMinute)
                DatePicker(boardString("结束"),selection:$end,displayedComponents:.hourAndMinute)
                BoardRowButton(boardString("保存免打扰")) {
                    let a = minute(start), b = minute(end)
                    if a == b { report(boardString("请选择不同的开始和结束时间。"), .error); return }
                    quiet("\(a)|\(b)|\(TimeZone.current.secondsFromGMT()/60)")
                }
                BoardRowButton(boardString("查询免打扰")) { quiet("") }
                BoardRowButton(boardString("关闭免打扰")) { quiet("0|0|0") }
            }.disabled(busy)
        }
    }
    private func report(_ text: String, _ nextTone: BoardNoticeTone = .success) {
        tone = nextTone
        note = text
        board.reportStatus(text, tone: nextTone)
    }
    func minute(_ date: Date) -> Int { Calendar.current.component(.hour,from:date)*60 + Calendar.current.component(.minute,from:date) }
    /// 通过 `plan` 通道读写白板系统主音量与静音状态；依赖 `sysVolSeq` 防止切教室后旧请求回写当前界面。
    func runSysVol(_ cmd: String) {
        guard !busy else { return }
        sysVolSeq += 1
        let seq = sysVolSeq
        busy = true; report(boardString("正在调节白板音量…"), .progress)
        Task {
            defer { if seq == sysVolSeq { busy = false } }
            do {
                let r = try await board.call(room, "plan", cmd)
                guard seq == sysVolSeq else { return }
                let p = r.split(separator: "|", omittingEmptySubsequences: false).map(String.init)
                guard p.count >= 3, p[0] == "V1", let v = Int(p[1]) else {
                    throw BoardError(boardString("请升级白板接收端以支持系统音量调节。"))
                }
                if v >= 0 && v <= 100 { sysVol = Double(v); sysVolLoaded = true }
                sysMuted = p[2] == "1"
                report(sysMuted ? boardString("白板已静音。") : boardString("白板系统音量：%d%%", max(0, v)), .success)
            } catch {
                guard seq == sysVolSeq else { return }
                report(error.localizedDescription, .error)
            }
        }
    }
    func quiet(_ cmd: String) {
        guard !busy else { return }; busy = true
        Task {
            defer { busy = false }
            do {
                let raw = try await board.call(room,"quiet",cmd)
                if cmd.isEmpty {
                    let v = raw.split(separator:"|").compactMap { Int($0) }
                    guard v.count >= 3 else { throw BoardError(boardString("无法读取免打扰设置。")) }
                    let manual = v.count >= 4 && v[3] != 0
                    let daily = v[0] != v[1] ? String(format:boardString("%02d:%02d 至 %02d:%02d（UTC 偏移 %d 分钟）"),v[0]/60,v[0]%60,v[1]/60,v[1]%60,v[2]) : ""
                    if manual {
                        report(daily.isEmpty ? boardString("免打扰已立即开启（直到手动关闭）。") : (boardString("免打扰已立即开启；每日 ") + daily), .success)
                    } else {
                        report(daily.isEmpty ? boardString("免打扰已关闭。") : daily, .success)
                    }
                } else if cmd == "now" {
                    report(boardString("免打扰已立即开启，直到手动关闭。"), .success)
                } else if cmd == "0|0|0" {
                    report(boardString("免打扰已关闭。"), .success)
                } else { report(boardString("白板免打扰设置已保存。"), .success) }
            } catch { report(error.localizedDescription, .error) }
        }
    }
    func scene(_ text: String) {
        guard !busy else { return }; busy = true
        tone = .progress
        Task {
            defer { busy = false }
            do {
                try await board.deliver(room, "scene", Data(text.utf8))
                report(boardString("白板已确认。"), .success)
            } catch {
                report(error.localizedDescription, .error)
            }
        }
    }
}
private struct DetailedPlaybackHistoryUnavailable: Error {}

private struct PlaybackHistoryEntry: Identifiable {
    let id: UInt32
    let title: String
    let detail: String
    let text: String

    init?(line: String, detailed: Bool) {
        let fields = line.components(separatedBy: "|")
        guard fields.count == (detailed ? 12 : 7),
              let serial = UInt32(fields[0]), let start = UInt32(fields[1]), let end = UInt32(fields[2]),
              let state = Int(fields[3]), (1...5).contains(state),
              let kind = ["read":boardString("文字朗读"), "audio":boardString("语音播放"), "text":boardString("文字展示"), "photo":boardString("图片展示")][fields[4]] else { return nil }
        id = serial
        let styles = ["", boardString("保留画面朗读"), boardString("配图讲解"), boardString("插播朗读")]
        let style = detailed ? Int(fields[6]).flatMap { styles.indices.contains($0) ? styles[$0] : nil } ?? "" : ""
        let display = fields[4] == "text" || fields[4] == "photo"
        let states = ["", boardString("播放中"), display ? boardString("已展示") : boardString("已完整播放"), boardString("已中断"), boardString("结束情况未知"), boardString("播放失败")]
        title = "#\(serial) · \(fields[5].isEmpty ? boardString("即时") : boardString("定时")) · \(style.isEmpty ? kind : style) · \(states[state])"
        func stamp(_ value: UInt32) -> String {
            Date(timeIntervalSince1970: Double(value)).formatted(date: .abbreviated, time: .standard)
        }
        var lines = [display ? boardString("展示 %@", stamp(start)) : boardString("开始 %@", stamp(start))]
        if !display && end > 0 { lines.append(boardString("结束 %@", stamp(end))) }
        if !fields[5].isEmpty { lines.append(boardString("任务编号 %@", fields[5])) }
        if detailed {
            guard let decoded = Data(base64Encoded: fields[11]), let content = String(data: decoded, encoding: .utf8) else { return nil }
            text = content
            if let count = UInt32(fields[7]), count > 0 { lines.append(boardString("设定播放 %d 遍", Int(count))) }
            if let ms = UInt32(fields[8]), ms > 0 { lines.append(boardString("单遍时长 %@ 秒", String(format: "%.1f", Double(ms) / 1000))) }
            if let failure = ["1":boardString("语音合成失败"), "2":boardString("音频输出失败"), "3":boardString("音频解码失败")][fields[9]] {
                lines.append(boardString("原因：%@", failure))
            }
            if fields[10] == "1" && !content.isEmpty { lines.append(boardString("旧版文字摘要")) }
        } else { text = fields[6] }
        detail = lines.joined(separator: "\n")
    }
}

private struct PlannedItem: Identifiable {
    let id: String, due: Int, title: String
}
@MainActor private struct NativePlanner: View {
    @ObservedObject var board: BoardControl
    let room: Connection
    let photo: Data?, sound: Data?
    @Binding var pane: Int
    @Binding var message: String
    @State private var version = ""
    @State private var size = 0
    @State private var face = 0
    @State private var repeats = 1
    @State private var speed = 2
    @State private var volume = 75.0
    @State private var ink = Color.white
    @State private var voice = ""
    @State private var voiceIDs: [String] = []
    @State private var labels: [String] = []
    @State private var items: [PlannedItem] = []
    @State private var due = Date().addingTimeInterval(120)
    @State private var end = Date().addingTimeInterval(7*86400)
    @AppStorage("teacher.planner.weekdays") private var weekdays = 62
    private var days: Set<Int> { Set((1...7).filter { weekdays & (1 << ($0 - 1)) != 0 }) }
    @AppStorage("teacher.planner.cycle") private var cycle = 0
    @AppStorage("teacher.planner.hold") private var hold = 10
    @State private var skip = ""
    @AppStorage("teacher.planner.kind") private var kind = "read"
    @State private var confirmHistoryClear = false
    @State private var historyLimit = 30
    @State private var hasOlderHistory = false
    @State private var receipts: [PlaybackHistoryEntry] = []
    @State private var historyWarning = ""
    @State private var note = ""
    @State private var busy = false
    var body: some View {
        Group {
            Picker(boardString("课堂工具"), selection:$pane) {
                Text(boardString("播放设置")).tag(0); Text(boardString("任务队列")).tag(1); Text(boardString("课堂工具")).tag(2)
            }.pickerStyle(.segmented)
            if busy { ProgressView() }
            if !note.isEmpty { Text(note).font(.callout) }
            if pane != 2 {
                BoardRowButton(boardString("刷新白板设置与任务")) { run { try await refresh() } }
            }
            if pane == 0, !version.isEmpty { Section(boardString("文字与声音")) { prefs } }
            if pane == 1 {
                Section(boardString("定时任务")) {
                    Picker(boardString("内容"), selection: $kind) {
                        Text(boardString("朗读文字")).tag("read"); Text(boardString("展示文字")).tag("text")
                        Text(boardString("朗读并请学生反馈")).tag("readfeedback"); Text(boardString("展示并请学生反馈")).tag("feedback")
                        Text(boardString("已选图片")).tag("photo"); Text(boardString("已选语音")).tag("audio")
                        Text(boardString("图片并请学生反馈")).tag("photofeedback"); Text(boardString("语音并请学生反馈")).tag("audiofeedback")
                    }
                    if !kind.hasPrefix("photo") && !kind.hasPrefix("audio") { TextField(boardString("通知内容"), text: $message, axis: .vertical) }
                    else { Text(kind.hasPrefix("photo") ? (photo == nil ? boardString("请先到媒体页选图") : boardString("已选择图片")) : (sound == nil ? boardString("请先到媒体页选择或录制语音") : boardString("已选择语音"))) }
                    DatePicker(boardString("首次时间"), selection: $due)
                    Stepper(boardString("至少展示 %d 秒", hold), value: $hold, in: 1...3600)
                    Picker(boardString("循环"), selection: $cycle) {
                        Text(boardString("仅一次")).tag(0); Text(boardString("每周")).tag(1); Text(boardString("单周")).tag(2); Text(boardString("双周")).tag(3)
                    }
                    if cycle != 0 {
                        DatePicker(boardString("有效期至"), selection: $end, displayedComponents: .date)
                        ForEach(1...7, id: \.self) { n in
                            Toggle([boardString("周日"),boardString("周一"),boardString("周二"),boardString("周三"),boardString("周四"),boardString("周五"),boardString("周六")][n-1],
                                   isOn: Binding(get: { days.contains(n) }, set: { enabled in
                                       let bit = 1 << (n - 1)
                                       weekdays = enabled ? weekdays | bit : weekdays & ~bit
                                   }))
                        }
                        TextField(boardString("跳过日期，如 2026-12-25，多个用空格分隔"), text: $skip)
                    }
                    BoardRowButton(boardString("添加到白板")) { run { try await add() } }.disabled(version.isEmpty)
                }
                Section(boardString("白板待执行队列")) {
                    if items.isEmpty { Text(boardString("暂无任务")).foregroundStyle(.secondary) }
                    ForEach(Array(items.enumerated()), id: \.element.id) { index, item in
                        VStack(alignment: .leading) {
                            Text(item.title); Text(Date(timeIntervalSince1970: Double(item.due)).formatted()).font(.caption)
                            HStack {
                                Button(boardString("接在此时间后")) { due = Date(timeIntervalSince1970: Double(item.due)); cycle = 0 }
                                if index > 0 && items[index-1].due == item.due { Button(boardString("上移")) { edit("move|\(version)|\(item.id)|up") } }
                                if index+1 < items.count && items[index+1].due == item.due { Button(boardString("下移")) { edit("move|\(version)|\(item.id)|down") } }
                                Button(boardString("取消任务"), role: .destructive) { edit("drop|\(version)|\(item.id)") }
                            }.buttonStyle(BoardPressStyle(.plain))
                        }
                    }
                }
            }
            if pane == 2 {
                RoomTools(board:board,room:room)
                Section(boardString("音频自检")) {
                    BoardRowButton(boardString("检查白板音频输出")) { run {
                        let s = try await board.call(room,"plan","diag").components(separatedBy:"|")
                        guard s.count >= 7, s[0] == "D1" else { throw BoardError(boardString("白板未提供自检结果。")) }
                        let output = s[5].isEmpty ? boardString("%@ 个输出", s[1]) : s[5]
                        note = boardString("设备：%@\n中文朗读：%@\n播报音量：%@%%\n系统静音：%@", output,
                                           boardString(s[2] == "1" ? "正常" : "不可用"), s[3],
                                           boardString(s[6] == "1" ? "是" : s[6] == "0" ? "否" : "未知"))
                    } }
                }
                Section(boardString("最近播放记录")) {
                    Text(room.label).font(.subheadline).foregroundStyle(.secondary)
                    BoardRowButton(boardString("刷新播放记录")) { run { try await readHistory() } }
                    if let latest = receipts.first {
                        Button(role: .destructive) { confirmHistoryClear = true } label: {
                            Label(boardString("清空播放记录"), systemImage: "trash")
                        }
                        .confirmationDialog(boardString("清空此白板的全部播放记录？"), isPresented: $confirmHistoryClear) {
                            Button(boardString("清空播放记录"), role: .destructive) {
                                run {
                                    _ = try await board.call(room, "plan", "clearlogs|\(latest.id)")
                                    try await readHistory()
                                }
                            }
                        }
                    }
                    if !historyWarning.isEmpty { Text(historyWarning).font(.footnote).foregroundStyle(.secondary) }
                    ForEach(receipts.prefix(historyLimit)) { record in
                        VStack(alignment: .leading, spacing: 6) {
                            Text(record.title).font(.headline)
                            Text(record.detail).font(.footnote).foregroundStyle(.secondary)
                            if !record.text.isEmpty { MessageBodyText(text: record.text) }
                        }.padding(.vertical, 4)
                    }
                    if hasOlderHistory || receipts.count > historyLimit {
                        BoardRowButton("…") { run { try await readHistory(more: true) } }
                            .accessibilityLabel(boardString("更早的播放记录"))
                    }
                    if historyLimit > 30 {
                        BoardRowButton(boardString("收起播放记录")) { historyLimit = 30 }
                            .disabled(busy)
                    }
                }
            }
        }
        .disabled(busy)
        .onAppear { if version.isEmpty { run { try await refresh() } } }
    }
    @ViewBuilder var prefs: some View {
        Picker(boardString("字号"), selection: $size) {
            ForEach(Array(Set([0,32,48,72,96,144,192,size])).sorted(), id: \.self) { n in Text(n == 0 ? boardString("自动") : String(n)).tag(n) }
        }
        Picker(boardString("字体"), selection: $face) {
            ForEach(0..<5) { n in Text([boardString("微软雅黑"),boardString("宋体"),boardString("楷体"),boardString("黑体"),"Arial"][n]).tag(n) }
        }
        ColorPicker(boardString("文字颜色"), selection: $ink, supportsOpacity: false)
        Text(boardString("白板播报音量 %d%%", Int(volume))); Slider(value: $volume, in: 0...100, step: 1)
        Stepper(boardString("默认播报 %d 遍", repeats), value: $repeats, in: 1...10)
        Picker(boardString("语速"), selection: $speed) { ForEach(0..<5) { n in Text([boardString("很慢"),boardString("较慢"),boardString("标准"),boardString("较快"),boardString("很快")][n]).tag(n) } }
        BoardRowButton(boardString("保存播放设置")) {
            var r: CGFloat = 0, g: CGFloat = 0, b: CGFloat = 0, a: CGFloat = 0
            guard UIColor(ink).getRed(&r, green: &g, blue: &b, alpha: &a) else { note = boardString("请选择 RGB 颜色。"); return }
            let rgb = (Int((r*255).rounded()) << 16) | (Int((g*255).rounded()) << 8) | Int((b*255).rounded())
            edit("prefs4|\(version)|\(size)|\(Int(volume))|\(face)|\(rgb)|\(repeats)|\(speed)")
        }
        BoardRowButton(boardString("读取可用音色")) { run { try await loadVoices("voices") } }
        if !voiceIDs.isEmpty {
            Picker(boardString("朗读音色"), selection: $voice) {
                ForEach(voiceIDs.indices, id: \.self) { i in Text(labels[i]).tag(voiceIDs[i]) }
            }
            BoardRowButton(boardString("保存音色")) { run { try await loadVoices("voice|" + voice); note = boardString("已保存音色。") } }
        }
    }
    func run(_ operation: @escaping @MainActor () async throws -> Void) {
        guard !busy else { return }; busy = true; note = ""
        Task { defer { busy = false }; do { try await operation() } catch { note = error.localizedDescription } }
    }
    func edit(_ command: String) {
        run { try parse(try await board.call(room,"plan",command)); note = boardString("白板已保存。") }
    }
    func refresh() async throws { try parse(try await board.call(room,"plan","list4")) }
    func parse(_ raw: String) throws {
        let lines = raw.split(separator:"\n").map(String.init)
        let h = (lines.first ?? "").components(separatedBy:"|")
        guard [7,9,10,11].contains(h.count), h[0] == "B1", Int(h[1]) != nil, let s = Int(h[2]), let v = Double(h[3]) else { throw BoardError(boardString("请刷新或更新 Windows 白板接收端。")) }
        version = h[1]; size = s; volume = v
        if h.count >= 9, let f = Int(h[7]), let rgb = Int(h[8]) {
            face = f
            ink = Color(red: Double((rgb >> 16) & 255)/255, green: Double((rgb >> 8) & 255)/255, blue: Double(rgb & 255)/255)
        }
        if h.count >= 10, let n = Int(h[9]) { repeats = n }
        if h.count >= 11, let sp = Int(h[10]) { speed = sp }
        items = lines.dropFirst().compactMap {
            let p = $0.components(separatedBy:"|")
            guard p.count >= 5, let time = Int(p[1]) else { return nil }
            return PlannedItem(id: p[0], due: time, title: p[4].isEmpty ? p[3] : p[4])
        }
    }
    func loadVoices(_ cmd: String) async throws {
        let raw = try await board.call(room,"plan",cmd)
        let rows = raw.split(separator:"\n").map { String($0).components(separatedBy:"|") }
        guard let h = rows.first, h.count == 3, h[1] == "voices" else { throw BoardError(boardString("白板未提供音色列表。")) }
        let options = rows.dropFirst().filter { $0.count == 2 }
        voiceIDs = options.map { $0[0] }; labels = options.map { $0[1] }; voice = h[2]
    }
    // 归档页与界面批次长度不同。保留跨页多取的记录，下次展开先消费缓存再向白板请求。
    func readHistory(more: Bool = false) async throws {
        let limit = more ? historyLimit + 30 : 30
        var items: [PlaybackHistoryEntry] = more ? receipts : []
        var older = more ? hasOlderHistory : true
        var notices = more && !historyWarning.isEmpty ? [historyWarning] : []
        // H2 archive blocks contain 20 rows. Keep surplus rows for the next tap.
        while items.count < limit && older {
            let cursor = items.last.map { $0.id - 1 } ?? 0
            let raw: String
            do {
                if cursor > 0 { raw = try await board.call(room, "plan", "receipts2|\(cursor)") }
                else if room.base.scheme == "https" { raw = try await board.call(room, "receiptdetails") }
                else { raw = try await board.call(room, "plan", "receipts2") }
            } catch is DetailedPlaybackHistoryUnavailable {
                if cursor > 0 { older = false; break }
                raw = try await board.call(room, "plan", "receipts")
            } catch {
                if cursor > 0 && !more { break }
                throw error
            }
            let rows = raw.split(separator: "\n")
            guard let head = rows.first, ["H1|0", "H1|1", "H2|0", "H2|1"].contains(String(head)) else {
                throw BoardError(boardString("无法读取播放记录。"))
            }
            let detailed = head.hasPrefix("H2|")
            let batch = rows.dropFirst().compactMap { PlaybackHistoryEntry(line: String($0), detailed: detailed) }
            if cursor > 0, let first = batch.first, first.id != cursor { older = false; break }
            if head.hasSuffix("|1") { notices.append(boardString("白板暂时无法将记录写入磁盘。")) }
            if !detailed { notices.append(boardString("当前白板或服务器提供旧版记录，文字仅保留摘要。")) }
            if batch.count < rows.count - 1 { notices.append(boardString("部分播放记录无法读取。")) }
            items += batch
            older = detailed && (batch.last?.id ?? 0) > 1
        }
        if items.isEmpty { notices.append(boardString("暂无播放记录。")) }
        receipts = items
        hasOlderHistory = older
        historyLimit = min(limit, max(30, items.count))
        historyWarning = notices.joined(separator: "\n")
    }
    func add() async throws {
        let data: Data
        switch kind {
        case "photo", "photofeedback": guard let photo else { throw BoardError(boardString("请先到媒体页选择图片。")) }; data = photo
        case "audio", "audiofeedback": guard let sound else { throw BoardError(boardString("请先选择或录制音频。")) }; data = sound
        default:
            let text = message.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !text.isEmpty, text.utf16.count <= 600, text.components(separatedBy:"\n").count <= 16 else { throw BoardError(boardString("请输入 1 至 600 个字符，最多 16 行。")) }
            data = Data(text.utf8)
        }
        let calendar = Calendar.current
        guard due > Date() else { throw BoardError(boardString("请选择未来的开始时间。")) }
        var dates = [Int(due.timeIntervalSince1970)]
        if cycle != 0 {
            let start = calendar.startOfDay(for: due), last = calendar.startOfDay(for: end)
            let span = calendar.dateComponents([.day], from: start, to: last).day ?? -1
            guard (0...366).contains(span), !days.isEmpty else { throw BoardError(boardString("请选择星期与一年内的截止日期。")) }
            let formatter = DateFormatter()
            formatter.locale = Locale(identifier:"en_US_POSIX"); formatter.dateFormat = "yyyy-MM-dd"
            let skipped = Set(skip.components(separatedBy: CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn:",，"))).filter { !$0.isEmpty })
            guard skipped.allSatisfy({ s in formatter.date(from:s).map { formatter.string(from:$0) == s } ?? false }) else { throw BoardError(boardString("跳过日期请按 YYYY-MM-DD 填写。")) }
            let monday = (calendar.component(.weekday, from: due)+5)%7
            dates = (0...span).compactMap { offset in
                guard let date = calendar.date(byAdding:.day,value:offset,to:due),
                      days.contains(calendar.component(.weekday,from:date)), !skipped.contains(formatter.string(from:date)),
                      cycle == 1 || ((monday+offset)/7)%2 == cycle-2 else { return nil }
                return Int(date.timeIntervalSince1970)
            }
        }
        guard let first = dates.first else { throw BoardError(boardString("有效期内没有匹配的上课日。")) }
        let id = String(UUID().uuidString.replacingOccurrences(of:"-",with:"").lowercased().prefix(16))
        var header = "\(version)|\(id)|\(first)|\(hold)|" + (dates.count > 1 ? "~" : "") + kind + "\n"
        if dates.count > 1 { header += dates.dropFirst().map { String($0) }.joined(separator:",") + "\n" }
        try parse(try await board.call(room,"addtask",payload:Data(header.utf8)+data))
        note = boardString("白板已保存 %d 次任务。", dates.count)
    }
}

private struct ReadCountPicker: View {
    @Binding var count: Int
    var body: some View {
        Picker(boardString("本条朗读次数"), selection: $count) {
            Text(boardString("沿用教室默认")).tag(0)
            ForEach(1...10, id: \.self) { n in Text(boardString("%d 遍", n)).tag(n) }
        }
    }
}

@MainActor private struct GroupPanel: View {
    @ObservedObject var board: BoardControl
    @AppStorage("teacher.group.count") private var count = 0
    @AppStorage("teacher.group.rooms") private var savedRooms = Data()
    @State private var message = ""
    @Environment(\.dismiss) private var dismiss
    private var selected: Set<URL> {
        let saved = (try? JSONDecoder().decode(Set<URL>.self, from: savedRooms)) ?? []
        return saved.intersection(board.rooms.map(\.base))
    }
    var body: some View {
        NavigationStack {
            Form {
                Section(boardString("选择要操作的教室")) {
                    ForEach(board.rooms, id: \.base) { room in
                        Toggle(room.label, isOn: Binding(get: { selected.contains(room.base) }, set: { on in
                            var rooms = selected
                            if on { rooms.insert(room.base) } else { rooms.remove(room.base) }
                            if let encoded = try? JSONEncoder().encode(rooms) { savedRooms = encoded }
                        }))
                    }
                }
                Section(boardString("朗读文字")) { TextEditor(text: $message).frame(minHeight: 90); ReadCountPicker(count: $count) }
                Section {
                    BoardRowButton(boardString("让所选白板朗读")) { board.sendGroup(to: selected, stop: false, message: message, count: count); dismiss() }
                        .disabled(selected.isEmpty || message.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    BoardRowButton(boardString("停止所选白板并退出"), role: .destructive) { board.sendGroup(to: selected, stop: true, message: ""); dismiss() }
                        .disabled(selected.isEmpty)
                }
            }.boardForm().boardBar().navigationTitle(boardString("多教室操作")).onAppear { message = board.text }
             .toolbar { ToolbarItem(placement: .cancellationAction) { Button(boardString("取消")) { dismiss() } } }
        }
    }
}

// The session runs on a serial queue so camera startup and dismissal cannot race.
private final class BoardCameraController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var onResult: ((Result<String, BoardError>) -> Void)?
    private let capture = AVCaptureSession()
    private let cameraQueue = DispatchQueue(label: "classboard.qr.camera")
    private var preview: AVCaptureVideoPreviewLayer?
    private var active = false
    private var returned = false
    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        let layer = AVCaptureVideoPreviewLayer(session: capture)
        layer.videoGravity = .resizeAspectFill
        view.layer.addSublayer(layer)
        preview = layer
    }
    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        active = true
        if AVCaptureDevice.authorizationStatus(for: .video) == .notDetermined {
            AVCaptureDevice.requestAccess(for: .video) { [weak self] _ in
                DispatchQueue.main.async { self?.openCamera() }
            }
        } else { openCamera() }
    }
    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        preview?.frame = view.bounds
        if let c = preview?.connection, c.isVideoOrientationSupported,
           let orientation = view.window?.windowScene?.interfaceOrientation {
            switch orientation {
            case .landscapeLeft: c.videoOrientation = .landscapeLeft
            case .landscapeRight: c.videoOrientation = .landscapeRight
            case .portraitUpsideDown: c.videoOrientation = .portraitUpsideDown
            default: c.videoOrientation = .portrait
            }
        }
    }
    override func viewWillDisappear(_ animated: Bool) {
        active = false
        super.viewWillDisappear(animated)
        let session = capture
        cameraQueue.async { if session.isRunning { session.stopRunning() } }
    }
    private func finish(_ result: Result<String, BoardError>) {
        guard active, !returned else { return }
        returned = true
        onResult?(result)
    }
    private func openCamera() {
        guard active, !returned else { return }
        guard AVCaptureDevice.authorizationStatus(for: .video) == .authorized else {
            finish(.failure(BoardError(boardString("请在 iPhone 设置中允许课堂白板访问相机，或手动填写地址。"))))
            return
        }
        let session = capture
        cameraQueue.async { [weak self] in
            guard let self else { return }
            if session.inputs.isEmpty {
                session.beginConfiguration()
                let output = AVCaptureMetadataOutput()
                guard let camera = AVCaptureDevice.default(for: .video),
                      let input = try? AVCaptureDeviceInput(device: camera), session.canAddInput(input) else {
                    session.commitConfiguration()
                    DispatchQueue.main.async { self.finish(.failure(BoardError(boardString("相机暂时不可用，请手动填写地址。")))) }
                    return
                }
                session.addInput(input)
                guard session.canAddOutput(output) else {
                    session.removeInput(input)
                    session.commitConfiguration()
                    DispatchQueue.main.async { self.finish(.failure(BoardError(boardString("相机不支持扫码，请手动填写地址。")))) }
                    return
                }
                session.addOutput(output)
                guard output.availableMetadataObjectTypes.contains(.qr) else {
                    session.removeOutput(output)
                    session.removeInput(input)
                    session.commitConfiguration()
                    DispatchQueue.main.async { self.finish(.failure(BoardError(boardString("相机不支持二维码，请手动填写地址。")))) }
                    return
                }
                output.setMetadataObjectsDelegate(self, queue: .main)
                output.metadataObjectTypes = [.qr]
                session.commitConfiguration()
            }
            if !session.isRunning { session.startRunning() }
        }
    }
    func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection) {
        for case let object as AVMetadataMachineReadableCodeObject in objects where object.type == .qr {
            if let value = object.stringValue { finish(.success(value)); return }
        }
    }
}
private struct CameraScanner: UIViewControllerRepresentable {
    let onResult: (Result<String, BoardError>) -> Void
    func makeUIViewController(context: Context) -> BoardCameraController {
        let camera = BoardCameraController()
        camera.onResult = onResult
        return camera
    }
    func updateUIViewController(_ controller: BoardCameraController, context: Context) {}
}

@MainActor private struct RoomPresence: View {
    let room: Connection
    let board: BoardControl
    @Environment(\.scenePhase) private var phase
    @Binding var feedback: String
    @Binding var feedbackKey: String
    private struct PollID: Equatable {
        let phase: ScenePhase
        let room: String
        let generation: Int
    }
    @State private var label = boardString("正在查询白板状态…")
    var body: some View {
        HStack(spacing: 6) {
            Circle()
                .fill(label.hasPrefix(boardString("白板在线")) ? Color.green : Color.secondary)
                .frame(width: 6, height: 6)
                .accessibilityHidden(true)
            Text(label).font(.footnote)
        }
            .task(id: PollID(phase: phase, room: room.inboxKey, generation: board.feedbackGeneration)) {
                guard phase == .active else { return }
                label = boardString("正在查询白板状态…")
                let states = ["offline":boardString("白板离线"), "idle":boardString("白板在线 · 待机"), "text":boardString("白板在线 · 展示文字"),
                              "read":boardString("白板在线 · 正在朗读"), "photo":boardString("白板在线 · 展示图片"), "audio":boardString("白板在线 · 播放音频")]
                while !Task.isCancelled {
                    var waiting = false
                    do {
                        let generation = board.feedbackGeneration
                        let reply = try await board.call(room, "status", observing: true)
                        try Task.checkCancellation()
                        let fields = reply.components(separatedBy:"|")
                        label = fields.count == 2 && Int(fields[1]) != nil ? states[fields[0]] ?? boardString("白板状态未知") : boardString("白板状态未知")
                        if fields.first == "offline" { feedbackKey = ""; feedback = boardString("白板离线") }
                        else if let f = try? await board.call(room,"plan","feedback",observing:true), f.hasPrefix("B2|") {
                            try Task.checkCancellation()
                            guard generation == board.feedbackGeneration, board.connection?.inboxKey == room.inboxKey else { continue }
                            if let raw = board.observeAnswer(f, room: room) {
                                // 清除只针对本班本题的当前状态，同文新题或等待转作答都要重新显示。
                                let parts = f.components(separatedBy: "|")
                                feedbackKey = room.inboxKey + "|" + parts[1] + "|" + parts[2]
                                waiting = parts[1] != "0" && parts[2] == "0" && raw.hasSuffix(" · 等待学生选择")
                                feedback = raw == "暂无课堂反馈" ? boardString("暂无课堂反馈") : raw
                            }
                        } else if !Task.isCancelled { feedbackKey = ""; feedback = boardString("暂时无法读取回应") }
                    } catch {
                        guard !Task.isCancelled else { return }
                        feedbackKey = ""
                        feedback = boardString("暂时无法读取回应")
                        label = boardString("状态未知 · 请检查连接或班级授权")
                    }
                    do { try await Task.sleep(nanoseconds: waiting ? 1_000_000_000 : 5_000_000_000) } catch { return }
                }
            }
    }
}

private struct SelectableMessageItem: Identifiable {
    let id = UUID()
    let text: String
}

@MainActor private struct SelectableMessageTextView: UIViewRepresentable {
    let text: String

    func makeUIView(context: Context) -> UITextView {
        let view = UITextView()
        view.isEditable = false
        view.isSelectable = true
        view.isScrollEnabled = true
        view.dataDetectorTypes = [.link]
        view.backgroundColor = .clear
        view.font = .preferredFont(forTextStyle: .body)
        view.adjustsFontForContentSizeCategory = true
        view.textColor = .label
        view.textContainerInset = UIEdgeInsets(top: 16, left: 16, bottom: 24, right: 16)
        return view
    }

    func updateUIView(_ uiView: UITextView, context: Context) {
        if uiView.text != text { uiView.text = text }
    }
}

@MainActor private struct SelectableMessageSheet: View {
    let text: String
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                Text(boardString("长按并拖动光标可选择部分文字复制"))
                    .font(.footnote).foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 16).padding(.vertical, 8)
                Divider()
                SelectableMessageTextView(text: text)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .navigationTitle(boardString("选择文字"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(boardString("复制全文")) {
                        UIPasteboard.general.string = text
                        dismiss()
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(boardString("完成")) { dismiss() }
                }
            }
        }
        .presentationDetents([.medium, .large])
    }
}

private struct MessageBodyText: View {
    let text: String
    var allowContextMenu = true
    private static let detector = try? NSDataDetector(types: NSTextCheckingResult.CheckingType.link.rawValue)

    private var linked: AttributedString {
        var result = AttributedString(text)
        let range = NSRange(text.startIndex..., in: text)
        for match in Self.detector?.matches(in: text, range: range) ?? [] {
            guard let url = match.url, let scheme = url.scheme?.lowercased(),
                  ["http", "https"].contains(scheme), url.host != nil,
                  let stringRange = Range(match.range, in: text),
                  let start = AttributedString.Index(stringRange.lowerBound, within: result),
                  let end = AttributedString.Index(stringRange.upperBound, within: result) else { continue }
            let range = start..<end
            result[range].link = url
            result[range].underlineStyle = .single
        }
        return result
    }

    @ViewBuilder var body: some View {
        if allowContextMenu {
            Text(linked).textSelection(.enabled)
                .contextMenu {
                    Button { UIPasteboard.general.string = text } label: {
                        Label(boardString("复制消息"), systemImage: "doc.on.doc")
                    }
                }
        } else {
            Text(linked)
        }
    }
}

private struct ChatMediaRef: Equatable, Identifiable {
    let id: String
    let kind: String
    let size: Int64
    let duration: Int
    let filename: String

    var isImage: Bool { kind == "image" }
    var isVoice: Bool { kind == "voice" }
    var isFile: Bool { kind == "file" }

    var sizeLabel: String {
        if size >= 1_048_576 { return String(format: "%.1f MB", Double(size) / 1_048_576.0) }
        if size >= 1024 { return String(format: "%.1f KB", Double(size) / 1024.0) }
        return "\(max(0, size)) B"
    }

    static func parse(_ raw: Substring?) -> ChatMediaRef? {
        guard let raw, raw.hasPrefix("media:") else { return nil }
        let parts = raw.split(separator: ":", maxSplits: 5, omittingEmptySubsequences: false)
        guard parts.count == 6, parts[1].count == 32 else { return nil }
        let id = String(parts[1])
        guard id.range(of: "^[0-9a-f]{32}$", options: .regularExpression) != nil else { return nil }
        let kind = String(parts[2])
        let size = Int64(parts[3]) ?? 0
        let duration = Int(parts[4]) ?? 0
        let decoded = String(parts[5]).removingPercentEncoding ?? String(parts[5])
        return ChatMediaRef(id: id, kind: kind, size: size, duration: duration, filename: decoded.isEmpty ? "attachment" : decoded)
    }
}

private struct InboxEntry: Identifiable {
    let id: Int64
    let source: Connection
    let date: Date
    let text: String
    let hasImage: Bool
    var media: ChatMediaRef? = nil
    var broadcast: Bool = false
    var roomLabel: String { source.label }
}

@MainActor private struct ZoomableInboxImage: UIViewRepresentable {
    let image: UIImage

    func makeUIView(context: Context) -> ImageViewport { ImageViewport(frame: .zero) }
    func updateUIView(_ viewport: ImageViewport, context: Context) { viewport.show(image) }

    final class ImageViewport: UIScrollView, UIScrollViewDelegate {
        private let picture = UIImageView()
        private var viewportSize = CGSize.zero

        override init(frame: CGRect) {
            super.init(frame: frame)
            delegate = self
            minimumZoomScale = 1
            maximumZoomScale = 8
            contentInsetAdjustmentBehavior = .never
            picture.isAccessibilityElement = true
            picture.accessibilityTraits = .image
            picture.accessibilityLabel = boardString("白板来图")
            picture.accessibilityHint = boardString("双指捏合缩放，也可双击切换放大。")
            picture.accessibilityCustomActions = [
                UIAccessibilityCustomAction(name: boardString("放大"), target: self, selector: #selector(accessibilityZoomIn(_:))),
                UIAccessibilityCustomAction(name: boardString("缩小"), target: self, selector: #selector(accessibilityZoomOut(_:)))
            ]
            addSubview(picture)

            let doubleTap = UITapGestureRecognizer(target: self, action: #selector(toggleZoom(_:)))
            doubleTap.numberOfTapsRequired = 2
            addGestureRecognizer(doubleTap)
        }

        required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

        func show(_ image: UIImage) {
            guard picture.image !== image else { return }
            picture.image = image
            viewportSize = .zero
            setNeedsLayout()
        }

        override func layoutSubviews() {
            super.layoutSubviews()
            guard let image = picture.image, bounds.width > 0, bounds.height > 0,
                  viewportSize != bounds.size else { return }
            viewportSize = bounds.size
            setZoomScale(1, animated: false)
            let scale = min(1, min(bounds.width / image.size.width, bounds.height / image.size.height))
            picture.frame = CGRect(origin: .zero, size: CGSize(width: image.size.width * scale, height: image.size.height * scale))
            contentSize = picture.frame.size
            centerPicture()
            contentOffset = CGPoint(x: -contentInset.left, y: -contentInset.top)
        }

        func viewForZooming(in scrollView: UIScrollView) -> UIView? { picture }
        func scrollViewDidZoom(_ scrollView: UIScrollView) { centerPicture() }

        private func centerPicture() {
            let x = max(0, (bounds.width - picture.frame.width) / 2)
            let y = max(0, (bounds.height - picture.frame.height) / 2)
            contentInset = UIEdgeInsets(top: y, left: x, bottom: y, right: x)
        }

        @objc private func toggleZoom(_ tap: UITapGestureRecognizer) {
            if zoomScale > 1.01 {
                setZoomScale(1, animated: true)
                return
            }
            let point = tap.location(in: picture)
            let width = bounds.width / 2, height = bounds.height / 2
            zoom(to: CGRect(x: point.x - width / 2, y: point.y - height / 2, width: width, height: height), animated: true)
        }

        @objc private func accessibilityZoomIn(_ action: UIAccessibilityCustomAction) -> Bool {
            setZoomScale(min(maximumZoomScale, zoomScale * 1.5), animated: true)
            return true
        }

        @objc private func accessibilityZoomOut(_ action: UIAccessibilityCustomAction) -> Bool {
            setZoomScale(max(minimumZoomScale, zoomScale / 1.5), animated: true)
            return true
        }
    }
}

// 按时间顺序固定当前班级的图片集合，使用正负序号区分收、发两侧。
@MainActor private struct InboxGallery: View {
    let board: BoardControl
    let entries: [InboxEntry]
    @State private var selected: Int64
    init(board: BoardControl, entry: InboxEntry, photos: [InboxEntry]) {
        self.board = board
        let sameRoom = photos.filter { $0.hasImage && $0.source.base == entry.source.base && $0.source.token == entry.source.token }
        entries = sameRoom.contains { $0.id == entry.id } ? sameRoom : [entry]
        _selected = State(initialValue: entry.id)
    }
    var body: some View {
        TabView(selection: $selected) {
            ForEach(entries) { photo in
                InboxImagePreview(board: board, entry: photo).tag(photo.id)
            }
        }.tabViewStyle(.page(indexDisplayMode: .never))
    }
}

// 气泡缩略图内存缓存（NSCache 自动响应内存警告），避免滚动或重绘时重复下载完整原图。
private enum ChatThumbCache {
    static let shared: NSCache<NSString, UIImage> = {
        let cache = NSCache<NSString, UIImage>()
        cache.countLimit = 48
        return cache
    }()
}

@MainActor private struct ChatThumbnail: View {
    let board: BoardControl
    let entry: InboxEntry
    @State private var thumbnail: (key: NSString, image: UIImage)?
    private var cacheKey: NSString {
        // 按教室与会话摘要隔离缓存，避免换账号后复用同编号的历史图片。
        (entry.source.inboxKey + "#" + (entry.media?.id ?? String(entry.id))) as NSString
    }
    var body: some View {
        let shown = thumbnail?.key == cacheKey ? thumbnail?.image : ChatThumbCache.shared.object(forKey: cacheKey)
        Group {
            if let shown {
                Image(uiImage: shown).resizable().scaledToFit().frame(maxWidth: 170, maxHeight: 120)
                    .clipShape(RoundedRectangle(cornerRadius: 10))
            } else { Label(boardString("查看图片"), systemImage: "photo") }
        }.task(id: cacheKey) {
            if let cached = ChatThumbCache.shared.object(forKey: cacheKey) {
                thumbnail = (cacheKey, cached)
                return
            }
            // 气泡仅保留降采样图，原图仍由预览页按需读取。
            guard let data = try? await board.inboxImage(entry), !Task.isCancelled,
                  let source = CGImageSourceCreateWithData(data as CFData, nil) else { return }
            let options: [CFString: Any] = [kCGImageSourceCreateThumbnailFromImageAlways: true,
                kCGImageSourceCreateThumbnailWithTransform: true, kCGImageSourceThumbnailMaxPixelSize: 420]
            if let cg = CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary) {
                let img = UIImage(cgImage: cg)
                ChatThumbCache.shared.setObject(img, forKey: cacheKey)
                thumbnail = (cacheKey, img)
            }
        }
    }
}

@MainActor private struct InboxImagePreview: View {
    @Environment(\.boardFamily) private var boardFamily
    @ObservedObject var board: BoardControl
    let entry: InboxEntry
    @Environment(\.dismiss) private var dismiss
    @State private var data: Data?
    @State private var image: UIImage?
    @State private var status = ""
    @State private var saving = false

    private func saveImage() async {
        guard let data, !saving else { return }
        saving = true
        defer { saving = false }
        let access = await PHPhotoLibrary.requestAuthorization(for: .addOnly)
        guard access == .authorized || access == .limited else {
            status = boardString("请在 iPhone 设置中允许课堂白板添加照片。")
            return
        }
        do {
            try await PHPhotoLibrary.shared().performChanges {
                PHAssetCreationRequest.forAsset().addResource(with: .photo, data: data, options: nil)
            }
            status = boardString("原图已保存到相册。")
        } catch { status = boardString("保存原图失败，请重试。") }
    }

    var body: some View {
        NavigationStack {
            Group {
                if let image {
                    ZoomableInboxImage(image: image).padding(12)
                } else if status.isEmpty { ProgressView(boardString("正在读取原图…")) }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background { BoardBackdrop() }
            .safeAreaInset(edge: .bottom) {
                VStack(spacing: 8) {
                    if !status.isEmpty { Text(status).font(.footnote) }
                    if image != nil {
                        Button { Task { await saveImage() } } label: {
                            Label(saving ? boardString("正在保存…") : boardString("保存到相册"), systemImage: "arrow.down.to.line")
                        }
                        .buttonStyle(BoardPressStyle(.prominent)).tint(boardFamily.action)
                        .disabled(saving)
                    }
                }.frame(maxWidth: .infinity).padding(12).background { BoardActionBar() }
            }
            .navigationTitle(boardString("白板图片"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button(boardString("关闭")) { dismiss() } } }
            .task {
                do {
                    let bytes = try await board.inboxImage(entry)
                    guard let preview = UIImage(data: bytes) else { throw BoardError(boardString("图片格式无效。")) }
                    data = bytes
                    image = preview
                } catch {
                    if !Task.isCancelled { status = boardString("无法加载图片，请重新打开消息再试。") }
                }
            }
        }
    }
}

private struct InboxReplyRecord: Identifiable {
    let id: Int64
    let sourceID: String
    let date: Date
    let fullScreen: Bool
    let readAt: Int64?
    let text: String
    let mine: Bool
    var media: ChatMediaRef? = nil

    var deliveryStatus: String {
        if fullScreen { return boardString("已展示") }
        guard let readAt else { return boardString("已读状态未知") }
        return boardString(readAt > 0 ? "已读" : "未读")
    }
}

private struct InboxReplySourceExpired: LocalizedError {
    var errorDescription: String? { boardString("原消息已过期，无法回复。") }
}

// 提醒随当前回复一起提交，重试期间不能从界面重新读取开关。
// 只持久化提醒位。全屏是当前回复的选项，启用时暂时忽略提醒。
private struct ReplyAlertToggles: View {
    @Binding var flags: Int
    @Binding var display: Bool

    private func chip(_ title: String, active: Bool, disabled: Bool = false, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(boardString(title))
                .font(.subheadline.weight(active ? .semibold : .regular))
                .foregroundStyle(active ? Color.accentColor : Color.secondary)
                .lineLimit(1).minimumScaleFactor(0.85)
                .padding(.horizontal, 12).padding(.vertical, 6)
                .background(active ? Color.accentColor.opacity(0.14) : Color.clear, in: Capsule())
                .overlay(Capsule().stroke(active ? Color.accentColor.opacity(0.55) : Color.secondary.opacity(0.35), lineWidth: 1))
        }
        .buttonStyle(.plain)
        .disabled(disabled)
        .opacity(disabled ? 0.45 : 1)
    }

    var body: some View {
        HStack(spacing: 10) {
            chip("弹窗", active: flags & 1 != 0, disabled: display) {
                flags = (flags & 1 != 0) ? (flags & ~1) : (flags | 1)
            }
            chip("提示音", active: flags & 2 != 0, disabled: display) {
                flags = (flags & 2 != 0) ? (flags & ~2) : (flags | 2)
            }
            chip("全屏", active: display) {
                display.toggle()
            }
            .accessibilityHint(boardString("在白板全屏展示回复（全班可见）"))
        }
    }
}

private struct ReplyAlerts: View {
    @Binding var flags: Int
    @Binding var display: Bool
    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            ReplyAlertToggles(flags: $flags, display: $display)
        }
    }
}

// 绑定来信教室，不读取主屏当前班级。只在收到明确回执后更新状态。
@MainActor private struct ReplyWindowCloseButton: View {
    let board: BoardControl
    let room: Connection
    @Binding var status: String
    var onError: ((String) -> Void)? = nil
    @State private var closing = false

    private func closeWindow() async {
        guard closing else { return }
        defer { closing = false }
        do {
            // 收件箱也可能包含未加入本机快捷列表的授权教室，按学校和会话校验。
            guard let origin = room.serverOrigin, !room.token.isEmpty,
                  board.rooms.contains(where: { $0.serverOrigin == origin && $0.token == room.token }) else {
                throw BoardError(boardString("此教室连接已更改，请刷新白板消息。"))
            }
            let answer = try await board.call(room, "replyclose", allowLocal: false)
            try Task.checkCancellation()
            switch answer {
            case "B1|closed": status = boardString("白板发消息窗口已关闭")
            case "B1|busy": onError?(boardString("白板正在处理消息，请稍后重试。"))
            default: onError?(boardString("未确认关闭，请检查白板连接和版本。"))
            }
        } catch {
            if !Task.isCancelled && !(error is CancellationError) {
                onError?(error.localizedDescription)
            }
        }
    }

    var body: some View {
        Button { closing = true } label: {
            Label(boardString(closing ? "正在关闭…" : "关闭白板对话窗"), systemImage: "xmark.rectangle")
                .font(.footnote.weight(.medium))
                .foregroundStyle(.secondary)
                .lineLimit(1).minimumScaleFactor(0.85)
                .padding(.horizontal, 4).padding(.vertical, 4)
        }
        .buttonStyle(.plain)
        .disabled(closing)
        .task(id: closing) { await closeWindow() }
    }
}

@MainActor private struct ReplyWindowRow: View {
    let board: BoardControl
    let room: Connection
    @Binding var status: String
    @State private var failure: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack {
                Text(status).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                Spacer(minLength: 4)
                ReplyWindowCloseButton(board: board, room: room, status: $status) { failure = $0 }
            }
            if let failure { Text(failure).font(.caption).foregroundStyle(.red) }
        }
    }
}

private struct InboxReplyAttempt: Codable {
    let alerts: Int
    let sourceID: Int64
    let text: String
    let fullScreen: Bool
    var nonce = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()

    static func body(_ draft: String) -> String {
        draft.components(separatedBy: .controlCharacters).joined(separator: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

private extension BoardControl {
    func inboxReplyWindow(for room: Connection) async -> String {
        switch try? await call(room, "replywindow", observing: true) {
        case "typing": return boardString("正在输入…")
        case "open": return boardString("白板发消息窗口已打开")
        case "closed": return boardString("白板发消息窗口已关闭")
        case "offline": return boardString("白板离线")
        default: return boardString("白板发消息窗口状态未知")
        }
    }

    // 回复关联到原来信及其教室。全屏展示和普通窗口回复通过不同路径确认成功。
    func sendInboxReply(_ reply: InboxReplyAttempt, to room: Connection) async throws {
        guard rooms.contains(where: {
            $0.base.host == room.base.host && $0.base.port == room.base.port && $0.token == room.token
        }) else { throw BoardError(boardString("此教室连接已更改，请刷新白板消息。")) }
        let prefix = reply.alerts == 0 ? "" : "!\(reply.alerts)\n"
        let request = "\(reply.sourceID)\n\(reply.nonce)\n\(prefix)\(reply.text)"
        if reply.fullScreen {
            try await deliver(room, "replydisplay", Data(request.utf8))
        } else {
            let ack = try await call(room, "reply", request, observing: true)
            guard ack == "reply-saved" else { throw BoardError(boardString("未获回复确认")) }
        }
    }

    // 撤回 3 分钟内发送的教师消息（含附带语音、图片或文件）。
    func recallInboxReply(_ seq: Int64, in room: Connection) async throws {
        guard rooms.contains(where: {
            $0.base.host == room.base.host && $0.base.port == room.base.port && $0.token == room.token
        }) else { throw BoardError(boardString("此教室连接已更改，请刷新白板消息。")) }
        let ack = try await call(room, "replyrecall", String(seq), observing: true, allowLocal: false)
        guard ack == "recalled" else { throw BoardError(boardString("撤回失败，请检查连接后重试。")) }
    }

    // 服务端按序号倒序返回。重复首页表示旧服务器忽略了游标，继续请求会造成死循环。
    private func historyPages(_ room: Connection, _ action: String, _ body: String, after: Int64 = 0, firstPage: Bool = false, cursor: Int64? = nil) async throws -> String {
        var before: Int? = cursor.map { Int($0) }
        var result = ""
        while true {
            try Task.checkCancellation()
            let page = try await call(room, action, body, revision: before, observing: true, allowLocal: false)
            let rows = page.split(separator: "\n")
            guard let first = rows.first, let last = rows.last,
                  let newest = Int(first.prefix { $0 != "\t" }),
                  let oldest = Int(last.prefix { $0 != "\t" }),
                  newest < (before ?? Int.max) else { break }
            result += page
            if firstPage || rows.count < (action == "inbox" ? 30 : 50) || Int64(oldest) <= after + 1 { break }
            before = oldest
        }
        return result
    }

    func replyHistory(for room: Connection, firstPage: Bool = false, cursor: Int64? = nil) async throws -> [InboxReplyRecord] {
        // 固定读取 8 列 readmedia2 格式：seq, source, time, mode, readAt, body, mediaTag, mine。
        let raw = try await historyPages(room, "replyhistory", "readmedia2", firstPage: firstPage, cursor: cursor)
        return raw.split(separator: "\n").compactMap { row in
            let fields = row.split(separator: "\t", maxSplits: 7, omittingEmptySubsequences: false)
            guard fields.count >= 6, let id = Int64(fields[0]), id > 0,
                  let time = Double(fields[2]), time.isFinite,
                  fields[3] == "window" || fields[3] == "display" else { return nil }
            let media = fields.count >= 7 ? ChatMediaRef.parse(fields[6]) : nil
            return InboxReplyRecord(id: id, sourceID: String(fields[1]),
                                    date: Date(timeIntervalSince1970: time), fullScreen: fields[3] == "display",
                                    readAt: Int64(fields[4]), text: String(fields[5]),
                                    mine: fields.count == 8 && fields[7] == "1", media: media)
        }
    }

    // 撤回可能发生在第二页及更早。只重读已展开的页，整批成功后再替换，避免保留已撤回的尾部。
    func refreshedReplies(for room: Connection, loaded: Int) async throws -> [InboxReplyRecord] {
        var result: [InboxReplyRecord] = []
        repeat {
            try Task.checkCancellation()
            let page = try await replyHistory(for: room, firstPage: true, cursor: result.last?.id)
            result.append(contentsOf: page)
            if page.count < 50 { break }
        } while result.count < loaded
        return result
    }

    func inboxEntries(for room: Connection, after: Int64 = 0, firstPage: Bool = false, cursor: Int64? = nil) async throws -> [InboxEntry] {
        let raw = try await historyPages(room, "inbox", "media", after: after, firstPage: firstPage, cursor: cursor)
        return raw.split(separator: "\n").compactMap { row in
            let fields = row.split(separator: "\t", maxSplits: 4, omittingEmptySubsequences: false)
            guard fields.count >= 3, let id = Int64(fields[0]), id > 0,
                  let time = Double(fields[1]), time.isFinite else { return nil }
            let tag = fields.count >= 4 ? fields[3] : ""
            let media = tag.isEmpty ? nil : ChatMediaRef.parse(tag)
            let hasImage = tag == "image" || media?.kind == "image"
            let broadcast = fields.count >= 5 && fields[4] == "1"
            return InboxEntry(id: id, source: room, date: Date(timeIntervalSince1970: time),
                              text: String(fields[2]), hasImage: hasImage, media: media, broadcast: broadcast)
        }
    }

    func inboxImage(_ entry: InboxEntry) async throws -> Data {
        if let media = entry.media {
            return try await exchange(entry.source, "chatmedia", media.id, observing: true, allowLocal: false)
        }
        return try await exchange(entry.source, "inboximage", String(entry.id), observing: true, allowLocal: false)
    }

    func downloadChatMedia(_ media: ChatMediaRef, from room: Connection) async throws -> Data {
        try await exchange(room, "chatmedia", media.id, observing: true, allowLocal: false)
    }

    /// 双向消息附件分块上传（1 MiB/块）：图片 ≤ 10 MB、语音 ≤ 60 秒、文件 ≤ 100 MB。
    /// 任一分块取消（Task.checkCancellation）或失败时主动调用 chatmediacancel 释放服务端暂存槽位。
    func uploadChatMedia(room: Connection, sourceID: Int64, kind: String, filename: String, duration: Int,
                         fileURL: URL, fileSize: Int, caption: String, flags: Int,
                         progress: @MainActor (Int) -> Void) async throws {
        let safeName = filename.replacingOccurrences(of: "\r", with: "").replacingOccurrences(of: "\n", with: "")
        let beginBody = "\(kind)\n\(fileSize)\n\(duration)\n\(safeName.isEmpty ? "file.bin" : safeName)"
        let uploadID = try await call(room, "chatmediabegin", beginBody, observing: true, allowLocal: false)
        guard uploadID.range(of: "^[0-9a-f]{32}$", options: .regularExpression) != nil else {
            throw BoardError(boardString("学校服务器需要升级后才能收发语音、图片和文件。"))
        }
        let handle = try FileHandle(forReadingFrom: fileURL)
        defer { try? handle.close() }
        let chunkSize = 1_048_576
        var offset = 0
        do {
            while offset < fileSize {
                try Task.checkCancellation()
                guard let chunk = try handle.read(upToCount: min(chunkSize, fileSize - offset)), !chunk.isEmpty else {
                    throw BoardError(boardString("读取本地文件失败。"))
                }
                var packet = Data(uploadID.utf8)
                packet.append(chunk)
                _ = try await call(room, "chatmediachunk", revision: offset, payload: packet, observing: true, allowLocal: false)
                offset += chunk.count
                progress(min(100, offset * 100 / max(1, fileSize)))
            }
            let nonce = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
            var lines = [uploadID, String(sourceID), nonce]
            if flags > 0 { lines.append("!\(flags)") }
            let cleanCaption = InboxReplyAttempt.body(caption)
            if flags > 0 || !cleanCaption.isEmpty { lines.append(cleanCaption) }
            _ = try await call(room, "chatmediafinish", lines.joined(separator: "\n"), observing: true, allowLocal: false)
        } catch {
            let cancel = Task { try? await self.call(room, "chatmediacancel", uploadID, observing: true, allowLocal: false) }
            _ = await cancel.value
            throw error
        }
    }

    // MARK: - 教师之间私聊接口
    func dmData(for room: Connection, action: String, body: Data = Data(), revision: Int? = nil) async throws -> Data {
        guard let origin = room.serverOrigin, !room.token.isEmpty else { throw BoardError(boardString("请先登录学校账号。")) }
        var request = URLRequest(url: origin.appendingPathComponent("account/dm/" + action), timeoutInterval: 15)
        request.httpMethod = "POST"
        request.setValue("1", forHTTPHeaderField: "X-Board-Client")
        request.setValue(room.token, forHTTPHeaderField: "X-Board-Key")
        if let revision { request.setValue(String(revision), forHTTPHeaderField: "X-Board-Revision") }
        if !body.isEmpty {
            request.httpBody = body
            request.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
        }
        let (data, response) = try await network.data(for: request)
        try Task.checkCancellation()
        let code = (response as? HTTPURLResponse)?.statusCode ?? 0
        if code == 409 { throw BoardError(boardString("超过 3 分钟无法撤回，或数据已变更。")) }
        if code == 404 { throw BoardError(boardString("服务端暂不支持教师对话或对象不存在。")) }
        guard code == 200 else { throw BoardError(boardString("教师对话请求失败。")) }
        return data
    }

    func dmCall(for room: Connection, action: String, body: String = "") async throws -> String {
        let data = try await dmData(for: room, action: action, body: Data(body.utf8))
        return String(decoding: data, as: UTF8.self)
    }

    func dmPeers(for room: Connection) async throws -> [TeacherDMPeer] {
        let raw = try await dmCall(for: room, action: "peers")
        return raw.split(separator: "\n").compactMap { line -> TeacherDMPeer? in
            let p = line.split(separator: "\t", omittingEmptySubsequences: false)
            guard p.count >= 7, let lseq = Int64(p[2]), let lin = Int64(p[3]), let ts = Int64(p[4]) else { return nil }
            return TeacherDMPeer(
                id: String(p[0]),
                name: String(p[1]),
                latestSeq: lseq,
                latestInSeq: lin,
                latestDate: ts > 0 ? Date(timeIntervalSince1970: TimeInterval(ts)) : nil,
                latestPreview: String(p[5]),
                stamp: String(p[6])
            )
        }
    }

    func dmHeads(for room: Connection) async throws -> [(peerID: String, name: String, latestInSeq: Int64)]? {
        guard let origin = room.serverOrigin, !room.token.isEmpty else { return nil }
        var request = URLRequest(url: origin.appendingPathComponent("account/dm/heads"), timeoutInterval: 4)
        request.httpMethod = "POST"
        request.setValue("1", forHTTPHeaderField: "X-Board-Client")
        request.setValue(room.token, forHTTPHeaderField: "X-Board-Key")
        let (data, response) = try await network.data(for: request)
        try Task.checkCancellation()
        let code = (response as? HTTPURLResponse)?.statusCode
        if code == 404 { return nil }
        guard code == 200 else { return nil }
        var out: [(String, String, Int64)] = []
        for line in String(decoding: data, as: UTF8.self).split(separator: "\n") {
            let p = line.split(separator: "\t", omittingEmptySubsequences: false)
            guard p.count >= 3, let seq = Int64(p[2]), seq > 0 else { continue }
            out.append((String(p[0]), String(p[1]), seq))
        }
        return out
    }

    func dmHistory(for room: Connection, peerID: String, before: Int64 = 0) async throws -> [TeacherDMMessage] {
        let req = before > 0 ? "\(peerID)\n\(before)" : peerID
        let raw = try await dmCall(for: room, action: "history", body: req)
        return raw.split(separator: "\n").compactMap { line -> TeacherDMMessage? in
            let p = line.split(separator: "\t", omittingEmptySubsequences: false)
            guard p.count >= 6, let seq = Int64(p[0]), let ts = Int64(p[1]), let dir = Int(p[2]),
                  let qseq = Int64(p[3]), let rat = Int64(p[4]) else { return nil }
            let media = p.count >= 7 ? ChatMediaRef.parse(p[6]) : nil
            return TeacherDMMessage(
                id: seq,
                date: Date(timeIntervalSince1970: TimeInterval(ts)),
                outgoing: dir == 1,
                quoteSeq: qseq,
                readAt: rat,
                text: String(p[5]),
                media: media
            )
        }
    }

    func dmSend(for room: Connection, peerID: String, quoteSeq: Int64, nonce: String, text: String) async throws -> Int64 {
        let clean = InboxReplyAttempt.body(text)
        let body = "\(peerID)\n\(quoteSeq)\n\(nonce)\n\(clean)"
        let ack = try await dmCall(for: room, action: "send", body: body)
        guard let seq = Int64(ack.trimmingCharacters(in: .whitespacesAndNewlines)) else { throw BoardError(boardString("消息发送未确认。")) }
        return seq
    }

    func dmMarkRead(for room: Connection, peerID: String, upTo: Int64) async throws {
        _ = try await dmCall(for: room, action: "read", body: "\(peerID)\n\(upTo)")
    }

    func dmRecall(for room: Connection, seq: Int64) async throws {
        _ = try await dmCall(for: room, action: "recall", body: String(seq))
    }

    func dmDelete(for room: Connection, seq: Int64) async throws {
        _ = try await dmCall(for: room, action: "delete", body: String(seq))
    }

    func dmClear(for room: Connection, peerID: String, upTo: Int64) async throws {
        _ = try await dmCall(for: room, action: "clear", body: "\(peerID)\n\(upTo)")
    }

    func dmDownloadMedia(for room: Connection, mediaID: String) async throws -> Data {
        try await dmData(for: room, action: "media", body: Data(mediaID.utf8))
    }

    func dmUploadMedia(for room: Connection, peerID: String, quoteSeq: Int64, kind: String, filename: String,
                       duration: Int, fileURL: URL, fileSize: Int, caption: String,
                       progress: @MainActor (Int) -> Void) async throws {
        let safeName = filename.replacingOccurrences(of: "\r", with: "").replacingOccurrences(of: "\n", with: "")
        let beginBody = "\(peerID)\n\(kind)\n\(fileSize)\n\(duration)\n\(safeName.isEmpty ? "file.bin" : safeName)"
        let uploadID = try await dmCall(for: room, action: "mediabegin", body: beginBody)
        guard uploadID.range(of: "^[0-9a-f]{32}$", options: .regularExpression) != nil else {
            throw BoardError(boardString("学校服务器需要升级后才能在教师对话中发送附件。"))
        }
        let handle = try FileHandle(forReadingFrom: fileURL)
        defer { try? handle.close() }
        let chunkSize = 1_048_576
        var offset = 0
        do {
            while offset < fileSize {
                try Task.checkCancellation()
                guard let chunk = try handle.read(upToCount: min(chunkSize, fileSize - offset)), !chunk.isEmpty else {
                    throw BoardError(boardString("读取本地文件失败。"))
                }
                var packet = Data(uploadID.utf8)
                packet.append(chunk)
                _ = try await dmData(for: room, action: "mediachunk", body: packet, revision: offset)
                offset += chunk.count
                progress(min(100, offset * 100 / max(1, fileSize)))
            }
            let nonce = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
            let cleanCaption = InboxReplyAttempt.body(caption)
            let finishBody = "\(uploadID)\n\(quoteSeq)\n\(nonce)\n\(cleanCaption)"
            _ = try await dmCall(for: room, action: "mediafinish", body: finishBody)
        } catch {
            let cancel = Task { try? await self.dmCall(for: room, action: "mediacancel", body: uploadID) }
            _ = await cancel.value
            throw error
        }
    }

    func dmCandidates(for room: Connection) async throws -> [TeacherFriendCandidate] {
        let raw = try await dmCall(for: room, action: "candidates")
        return raw.split(separator: "\n").compactMap { line -> TeacherFriendCandidate? in
            let p = line.split(separator: "\t", omittingEmptySubsequences: false)
            guard p.count >= 3 else { return nil }
            return TeacherFriendCandidate(id: String(p[0]), name: String(p[1]), relation: String(p[2]))
        }
    }

    func dmFriendAction(for room: Connection, action: String, peerID: String) async throws -> String {
        try await dmCall(for: room, action: action, body: peerID)
    }
}

private struct TeacherFriendCandidate: Identifiable, Equatable {
    let id: String
    let name: String
    let relation: String
}

private struct TeacherDMPeer: Identifiable, Hashable {
    let id: String
    let name: String
    let latestSeq: Int64
    let latestInSeq: Int64
    let latestDate: Date?
    let latestPreview: String
    let stamp: String

    static func cursorKey(origin: URL?, token: String, peerID: String) -> String {
        let scope = (origin?.absoluteString ?? "") + "|" + token
        return "dm." + SHA256.hash(data: Data(scope.utf8)).map { String(format: "%02x", $0) }.joined() + "|" + peerID
    }

    func unread(origin: URL?, token: String) -> Bool {
        let seen = UserDefaults.standard.string(forKey: Self.cursorKey(origin: origin, token: token, peerID: id) + ".seen").flatMap { Int64($0) } ?? 0
        return latestInSeq > seen
    }
}

private struct TeacherDMMessage: Identifiable, Equatable {
    let id: Int64
    let date: Date
    let outgoing: Bool
    let quoteSeq: Int64
    let readAt: Int64
    let text: String
    let media: ChatMediaRef?
}

/// 班级对话语音录制（16 kHz / 16-bit 单声道标准 WAV，上限 60 秒）与语音播放控制器。
/// 通过 TeacherDictation.claimAudio 协调系统音频会话，离开页面或退后台时主动释放。
@MainActor private final class ChatVoiceController: NSObject, ObservableObject, AVAudioPlayerDelegate {
    @Published private(set) var recording = false
    @Published private(set) var elapsed = 0
    @Published private(set) var playingID: String? = nil
    @Published private(set) var loadingID: String? = nil

    private let audioOwner = UUID()
    private var recorder: AVAudioRecorder?
    private var recordURL: URL?
    private var recordTimer: Task<Void, Never>?
    private var player: AVAudioPlayer?
    private var loadTask: Task<Void, Never>?
    private var voiceCache: [String: Data] = [:]
    private var voiceCacheOrder: [String] = []

    private func releaseAudioIfIdle() {
        guard !recording && playingID == nil && loadingID == nil else { return }
        if TeacherDictation.releaseAudio(audioOwner) {
            try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
        }
    }

    // 离开对话时作废尚未返回的系统授权，避免旧班级在后台开始录音。
    private var permissionID = UUID()
    func startRecording(onAutoFinish: @escaping (URL, Int) -> Void, onError: @escaping (String) -> Void) {
        guard !recording else { return }
        stopPlayback()
        let request = UUID()
        permissionID = request
        let session = AVAudioSession.sharedInstance()
        session.requestRecordPermission { [weak self] allowed in
            Task { @MainActor [weak self] in
                guard let self, self.permissionID == request else { return }
                guard allowed else {
                    onError(boardString("请在 iPhone 设置中允许课堂白板使用麦克风。"))
                    return
                }
                let cafURL = FileManager.default.temporaryDirectory.appendingPathComponent("cb-voice-\(UUID().uuidString).caf")
                do {
                    TeacherDictation.claimAudio(self.audioOwner)
                    try session.setCategory(.playAndRecord, mode: .default, options: [.defaultToSpeaker])
                    try session.setActive(true)
                    let settings: [String: Any] = [
                        AVFormatIDKey: kAudioFormatLinearPCM,
                        AVSampleRateKey: 16000.0,
                        AVNumberOfChannelsKey: 1,
                        AVLinearPCMBitDepthKey: 16,
                        AVLinearPCMIsFloatKey: false,
                        AVLinearPCMIsBigEndianKey: false
                    ]
                    let mic = try AVAudioRecorder(url: cafURL, settings: settings)
                    guard mic.record(forDuration: 60) else { throw BoardError(boardString("无法开始录音。")) }
                    self.recordURL = cafURL
                    self.recorder = mic
                    self.elapsed = 0
                    self.recording = true
                    self.recordTimer?.cancel()
                    self.recordTimer = Task { [weak self] in
                        while let self, self.recording && !Task.isCancelled {
                            try? await Task.sleep(nanoseconds: 1_000_000_000)
                            guard !Task.isCancelled, self.recording else { return }
                            self.elapsed += 1
                            if self.elapsed >= 60 {
                                if let finished = self.finishRecording(onError: onError) {
                                    onAutoFinish(finished.0, finished.1)
                                }
                                return
                            }
                        }
                    }
                } catch {
                    try? FileManager.default.removeItem(at: cafURL)
                    self.recording = false
                    self.releaseAudioIfIdle()
                    onError(boardString("无法开始录音，请检查麦克风。"))
                }
            }
        }
    }

    func finishRecording(onError: @escaping (String) -> Void) -> (URL, Int)? {
        guard recording else { return nil }
        recordTimer?.cancel(); recordTimer = nil
        let seconds = max(1, min(60, elapsed))
        recorder?.stop(); recorder = nil
        recording = false
        elapsed = 0
        defer { releaseAudioIfIdle() }
        guard let cafURL = recordURL else { return nil }
        recordURL = nil
        defer { try? FileManager.default.removeItem(at: cafURL) }
        do {
            let wavURL = try Self.exportStandardWav(from: cafURL)
            return (wavURL, seconds)
        } catch {
            onError((error as? BoardError)?.message ?? boardString("录音读取失败，请重新录制。"))
            return nil
        }
    }

    func cancelRecording() {
        permissionID = UUID()
        recordTimer?.cancel(); recordTimer = nil
        recorder?.stop(); recorder = nil
        recording = false
        elapsed = 0
        if let cafURL = recordURL {
            try? FileManager.default.removeItem(at: cafURL)
            recordURL = nil
        }
        releaseAudioIfIdle()
    }

    func togglePlayback(media: ChatMediaRef, room: Connection, board: BoardControl, onError: @escaping (String) -> Void) {
        togglePlayback(mediaID: media.id, onError: onError) {
            try await board.downloadChatMedia(media, from: room)
        }
    }

    func toggleDMPlayback(media: ChatMediaRef, room: Connection, board: BoardControl, onError: @escaping (String) -> Void) {
        togglePlayback(mediaID: media.id, onError: onError) {
            try await board.dmDownloadMedia(for: room, mediaID: media.id)
        }
    }

    private func togglePlayback(mediaID targetID: String, onError: @escaping (String) -> Void, fetch: @escaping () async throws -> Data) {
        if playingID == targetID || loadingID == targetID {
            stopPlayback()
            return
        }
        if recording { cancelRecording() }
        stopPlayback()
        loadingID = targetID
        loadTask = Task { [weak self] in
            guard let self else { return }
            do {
                let data: Data
                if let cached = self.voiceCache[targetID] {
                    data = cached
                } else {
                    let fetched = try await fetch()
                    guard !Task.isCancelled, self.loadingID == targetID else { return }
                    self.voiceCache[targetID] = fetched
                    self.voiceCacheOrder.append(targetID)
                    while self.voiceCacheOrder.count > 8 {
                        let oldest = self.voiceCacheOrder.removeFirst()
                        self.voiceCache.removeValue(forKey: oldest)
                    }
                    data = fetched
                }
                guard !Task.isCancelled, self.loadingID == targetID else { return }
                TeacherDictation.claimAudio(self.audioOwner)
                let session = AVAudioSession.sharedInstance()
                try session.setCategory(.playback, mode: .default, options: [])
                try session.setActive(true)
                let audioPlayer = try AVAudioPlayer(data: data)
                audioPlayer.delegate = self
                guard audioPlayer.play() else { throw BoardError(boardString("无法播放该语音。")) }
                self.player = audioPlayer
                self.loadingID = nil
                self.playingID = targetID
            } catch {
                guard !Task.isCancelled, self.loadingID == targetID else { return }
                self.loadingID = nil
                self.playingID = nil
                self.releaseAudioIfIdle()
                onError((error as? BoardError)?.message ?? boardString("语音下载或播放失败，请重试。"))
            }
        }
    }

    // 试听只读本地 WAV，不触发上传，复用历史语音播放的音频会话。
    func preview(_ url: URL) throws {
        stopPlayback()
        TeacherDictation.claimAudio(audioOwner)
        do {
            let session = AVAudioSession.sharedInstance()
            try session.setCategory(.playback, mode: .default)
            try session.setActive(true)
            let audio = try AVAudioPlayer(contentsOf: url)
            audio.delegate = self
            guard audio.play() else { throw BoardError(boardString("无法播放该语音。")) }
            player = audio
            playingID = url.absoluteString
        } catch { releaseAudioIfIdle(); throw error }
    }

    func stopPlayback() {
        loadTask?.cancel(); loadTask = nil
        player?.stop(); player = nil
        loadingID = nil
        playingID = nil
        releaseAudioIfIdle()
    }

    func stopAll() {
        cancelRecording()
        stopPlayback()
    }

    nonisolated func audioPlayerDidFinishPlaying(_ player: AVAudioPlayer, successfully flag: Bool) {
        Task { @MainActor [weak self] in self?.stopPlayback() }
    }

    nonisolated func audioPlayerDecodeErrorDidOccur(_ player: AVAudioPlayer, error: Error?) {
        Task { @MainActor [weak self] in self?.stopPlayback() }
    }

    // 封装标准 44 字节 RIFF/WAVE PCM 文件，确保 Windows 白板、教师端及浏览器都能直接播放。
    private static func exportStandardWav(from sourceURL: URL) throws -> URL {
        let file = try AVAudioFile(forReading: sourceURL, commonFormat: .pcmFormatInt16, interleaved: false)
        let format = file.processingFormat
        let frames = Int(file.length)
        guard frames > 0, frames <= 16000 * 62,
              let buffer = AVAudioPCMBuffer(pcmFormat: format, frameCapacity: AVAudioFrameCount(frames)) else {
            throw BoardError(boardString("录音为空或时长超限，请重新录制。"))
        }
        try file.read(into: buffer)
        guard let samples = buffer.int16ChannelData?[0], buffer.frameLength > 0 else {
            throw BoardError(boardString("录音为空，请重新录制。"))
        }
        let sampleRate = UInt32(max(8000, Int(format.sampleRate.rounded())))
        let dataBytes = UInt32(buffer.frameLength) * 2
        var wav = Data(capacity: 44 + Int(dataBytes))
        func appendLE<T: FixedWidthInteger>(_ value: T) {
            var le = value.littleEndian
            withUnsafeBytes(of: &le) { wav.append(contentsOf: $0) }
        }
        wav.append(contentsOf: "RIFF".utf8)
        appendLE(dataBytes + 36)
        wav.append(contentsOf: "WAVEfmt ".utf8)
        appendLE(UInt32(16))
        appendLE(UInt16(1))
        appendLE(UInt16(1))
        appendLE(sampleRate)
        appendLE(sampleRate * 2)
        appendLE(UInt16(2))
        appendLE(UInt16(16))
        wav.append(contentsOf: "data".utf8)
        appendLE(dataBytes)
        wav.append(UnsafeBufferPointer(start: samples, count: Int(buffer.frameLength)))
        let dest = FileManager.default.temporaryDirectory.appendingPathComponent("cb-voice-\(UUID().uuidString).wav")
        try wav.write(to: dest, options: .atomic)
        return dest
    }
}

private struct ChatFileShareItem: Identifiable {
    let id = UUID()
    let url: URL
    let cleanupDir: URL
}

private struct ChatFileShareSheet: UIViewControllerRepresentable {
    let url: URL
    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: [url], applicationActivities: nil)
    }
    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}

// 权限请求绑定到不可变的教室快照。切班只重建这一行，旧回执不会修改新班开关。
@MainActor private struct InboxClassControls: View {
    @ObservedObject var board: BoardControl
    let room: Connection
    @State private var messagePolicy: Bool?
    @State private var policyBusy = false
    @State private var policyError = ""

    private func loadMessagePolicy(_ allow: Bool? = nil) async {
        guard !policyBusy else { return }
        policyBusy = true
        policyError = ""
        defer { policyBusy = false }
        do {
            let command = allow.map { $0 ? "allow" : "block" } ?? ""
            let result = try await board.call(room, "messagepolicy", command, observing: true)
            guard result == "allowed" || result == "blocked" else { throw BoardError(boardString("发件状态无效")) }
            messagePolicy = result == "allowed"
        } catch {
            if !Task.isCancelled { policyError = boardString("无法更新白板发件设置，请检查服务器版本或连接。") }
        }
    }

    private var selector: some View {
        Menu {
            ForEach(board.rooms.filter { $0.serverOrigin == room.serverOrigin && $0.token == room.token }, id: \.base) { item in
                Button {
                    guard !board.busy, !policyBusy, board.connection?.inboxKey == room.inboxKey,
                          item.base != room.base else { return }
                    board.choose(item)
                } label: {
                    if item.base == room.base { Label(item.label, systemImage: "checkmark") }
                    else { Text(item.label) }
                }
            }
        } label: {
            HStack(spacing: 5) {
                Text(room.label).font(.subheadline.weight(.semibold))
                Image(systemName: "chevron.up.chevron.down").font(.caption.weight(.semibold))
            }
            .frame(minHeight: 44).contentShape(Rectangle())
        }
        .disabled(board.busy || policyBusy)
        .accessibilityLabel(boardString("切换班级"))
        .accessibilityValue(room.label)
    }

    @ViewBuilder private var permission: some View {
        if let messagePolicy {
            Toggle(boardString("允许白板发件"), isOn: Binding(
                get: { messagePolicy },
                set: { value in Task { await loadMessagePolicy(value) } }
            )).font(.subheadline).disabled(policyBusy)
        } else if policyBusy {
            ProgressView().accessibilityLabel(boardString("正在读取发件设置"))
        } else {
            Button(boardString("读取发件设置")) { Task { await loadMessagePolicy() } }
                .buttonStyle(.borderless)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            // 横向空间不足时分行显示，保留完整的班名和开关触控区域。
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 12) {
                    selector.fixedSize(horizontal: true, vertical: false)
                    Spacer(minLength: 0)
                    permission.fixedSize(horizontal: true, vertical: false)
                }
                VStack(alignment: .leading, spacing: 2) { selector; permission }
            }
            if !policyError.isEmpty { Text(policyError).font(.footnote).foregroundStyle(.secondary) }
        }
        .task { await loadMessagePolicy() }
    }
}

@MainActor private struct NativeInbox: View {
    @ObservedObject var board: BoardControl
    let initialRoom: Connection
    // 弹窗可以来自另一所学校。只在消息中心使用来源会话，不切换主页面控制目标。
    var noticeClose: (() -> Void)? = nil
    @State private var routedNotice = false
    private var room: Connection { noticeClose == nil ? (board.connection ?? initialRoom) : initialRoom }
    private func closeInbox() {
        if let noticeClose { noticeClose() } else { dismiss() }
    }
    @Environment(\.dismiss) private var dismiss
    struct ClassroomInbox: Identifiable {
        let source: Connection
        var entries: [InboxEntry]?
        var replies: [InboxReplyRecord]?
        var complete = false
        var awaitingHistory = false
        var stamp = ""
        var id: URL { source.base }

        // 提醒游标可能由后台通知推进，阅读位置只在进入对话时更新。
        var unread: Bool {
            let seen = UserDefaults.standard.string(forKey: source.inboxKey + ".seen").flatMap { Int64($0) } ?? 0
            return (entries?.first?.id ?? 0) > seen
        }

        var latestActivity: (date: Date, id: Int64)? {
            var latest: (date: Date, id: Int64)?
            if let entry = entries?.first { latest = (entry.date, entry.id) }
            if let reply = replies?.first, latest == nil || reply.date >= (latest?.date ?? .distantPast) {
                latest = (reply.date, reply.id)
            }
            return latest
        }

        var photos: [InboxEntry] {
            conversation.compactMap { item in
                switch item {
                case .received(let entry): return entry.hasImage ? entry : nil
                case .sent(let reply):
                    guard let media = reply.media, media.isImage else { return nil }
                    return InboxEntry(id: -reply.id, source: source, date: reply.date, text: reply.text, hasImage: true, media: media)
                }
            }
        }

        var conversation: [ConversationMessage] {
            let incoming = (entries ?? []).map(ConversationMessage.received)
            let outgoing = (replies ?? []).map(ConversationMessage.sent)
            return (incoming + outgoing).sorted { a, b in
                if a.date != b.date { return a.date < b.date }
                if a.outgoing != b.outgoing { return !a.outgoing }
                return a.sequence < b.sequence
            }
        }
    }

    enum ConversationMessage: Identifiable {
        case received(InboxEntry)
        case sent(InboxReplyRecord)

        var id: String { "\(outgoing ? "sent" : "received")-\(sequence)" }
        var outgoing: Bool { if case .sent = self { return true }; return false }
        var sequence: Int64 {
            switch self { case .received(let entry): return entry.id; case .sent(let reply): return reply.id }
        }
        var date: Date {
            switch self { case .received(let entry): return entry.date; case .sent(let reply): return reply.date }
        }
        var text: String {
            switch self { case .received(let entry): return entry.text; case .sent(let reply): return reply.text }
        }
    }

    private enum InboxRoute: Hashable {
        case room(URL)
        case dm(String, String)
    }

    var initialDM: (id: String, name: String)? = nil
    // 由弹窗或系统通知直达对应对话时为 true：直接把目标对话作为根视图，左缘右滑直接退回原界面。
    var directOnly: Bool = false
    @State private var inboxPath: [InboxRoute] = []
    @State private var classrooms: [ClassroomInbox] = []
    @State private var dmPeers: [TeacherDMPeer] = []
    @State private var dmSeenRevision = 0
    @State private var refreshing = false
    @State private var error = ""
    @State private var loading = true
    @State private var imageEntry: InboxEntry?
    @State private var deletingEntry: InboxEntry?
    @State private var hiddenEntries = Set<Int64>()
    @State private var historyVersion = 0
    @State private var statusRefreshTick = 0
    @AppStorage("teacher.inbox.dmExpanded") private var dmExpanded = true
    @AppStorage("teacher.inbox.roomsExpanded") private var roomsExpanded = true
    @AppStorage("teacher.inbox.boardStatusExpanded") private var boardStatusExpanded = false
    @AppStorage("teacher.inbox.barkExpanded") private var barkExpanded = false
    @State private var showFriendsSheet = false

    private var hasUnreadDM: Bool {
        _ = dmSeenRevision
        return dmPeers.contains { $0.unread(origin: room.serverOrigin, token: room.token) }
    }
    private var hasUnreadRooms: Bool {
        classrooms.contains { $0.unread }
    }

    private func delete(_ entry: InboxEntry) async {
        do {
            let ack = try await board.call(entry.source, "inboxdelete", String(entry.id), observing: true)
            guard ack == "deleted" else { throw BoardError(boardString("无法删除消息。")) }
            historyVersion += 1
            hiddenEntries.insert(entry.id)
            if let index = classrooms.firstIndex(where: { $0.id == entry.source.base }) {
                classrooms[index].entries?.removeAll { $0.id == entry.id }
            }
        } catch { self.error = boardString("无法删除消息，请检查连接或更新学校服务器。") }
    }

    private func sectionToggleRow(title: String, expanded: Binding<Bool>, unread: Bool) -> some View {
        Button {
            withAnimation(.easeInOut(duration: 0.18)) { expanded.wrappedValue.toggle() }
        } label: {
            HStack(spacing: 8) {
                Image(systemName: expanded.wrappedValue ? "chevron.down" : "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .frame(width: 14)
                Text(title)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
                Spacer()
            }
            .padding(.leading, 15)
            .padding(.vertical, 2)
            .contentShape(Rectangle())
            .overlay(alignment: .topLeading) {
                if !expanded.wrappedValue && unread {
                    Circle().fill(Color.red).frame(width: 9, height: 9).padding(.top, 5)
                }
            }
        }
        .buttonStyle(.plain)
    }

    var body: some View {
        Group {
            if directOnly {
                NavigationStack {
                    Group {
                        // 授权确认后再创建会话，确保首次出现时就有草稿和轮询所需的来源。
                        if loading {
                            ProgressView(boardString("正在读取"))
                        } else if !error.isEmpty {
                            Button(error) { Task { await refresh() } }
                        } else if let dm = initialDM {
                            TeacherDMConversationView(board: board, room: room, peerID: dm.id, peerName: dm.name) {
                                dmSeenRevision += 1
                            }
                        } else if classrooms.contains(where: { $0.id == initialRoom.base }) {
                            ConversationView(board: board, id: initialRoom.base, classrooms: $classrooms, historyVersion: $historyVersion, refresh: refresh,
                                             openImage: { imageEntry = $0 },
                                             remove: { deletingEntry = $0 })
                        } else {
                            Text(boardString("无法读取消息，请检查学校服务器和教室权限。"))
                        }
                    }
                    .toolbar {
                        ToolbarItem(placement: .topBarLeading) {
                            Button { closeInbox() } label: {
                                HStack(spacing: 4) {
                                    Image(systemName: "chevron.left").font(.body.weight(.semibold))
                                    Text(boardString("返回"))
                                }
                            }
                        }
                    }
                    .boardSwipeBack { closeInbox() }
                }
            } else {
                NavigationStack(path: $inboxPath) {
                    List {
                        inboxListSections
                    }
                    .listStyle(.plain)
                    .scrollContentBackground(.hidden)
                    .background(BoardPalette.background)
                    .boardBar()
                    // 对话页保留系统返回手势，只在列表根页关闭收件箱。
                    .boardSwipeBack { if inboxPath.isEmpty { closeInbox() } }
                    .navigationTitle(boardString("消息中心"))
                    .navigationBarTitleDisplayMode(.inline)
                    .navigationDestination(for: InboxRoute.self) { route in
                        switch route {
                        case .room(let id):
                            ConversationView(board: board, id: id, classrooms: $classrooms, historyVersion: $historyVersion, refresh: refresh,
                                             openImage: { imageEntry = $0 },
                                             remove: { deletingEntry = $0 })
                        case .dm(let peerID, let peerName):
                            TeacherDMConversationView(board: board, room: room, peerID: peerID, peerName: peerName) {
                                dmSeenRevision += 1
                                Task { if let list = try? await board.dmPeers(for: room) { dmPeers = list } }
                            }
                        }
                    }
                    .toolbar { ToolbarItem(placement: .confirmationAction) { Button(boardString("完成")) { closeInbox() } } }
                    .refreshable { await refresh() }
                }
            }
        }
        // 先拿到本次授权快照，再按摘要复用首屏，避免显示已撤权教室。
        .task {
            InboxLocalCache.io.async { InboxLocalCache.trim() }
            await refresh()
            await pollClassList()
        }
        .sheet(isPresented: $showFriendsSheet) {
            TeacherFriendsSheet(board: board, room: room) {
                Task { if let list = try? await board.dmPeers(for: room) { dmPeers = list } }
            }
        }
        .sheet(item: $imageEntry) { entry in InboxGallery(board: board, entry: entry, photos: classrooms.first { $0.id == entry.source.base }?.photos ?? []) }
        .alert(boardString("删除这条消息？"), isPresented: Binding(
            get: { deletingEntry != nil },
            set: { if !$0 { deletingEntry = nil } }
        ), presenting: deletingEntry) { entry in
            Button(boardString("删除"), role: .destructive) { Task { await delete(entry) } }
            Button(boardString("取消"), role: .cancel) {}
        } message: { _ in Text(boardString("消息将从当前学校账号的收件箱移除。")) }
    }

    @ViewBuilder private var inboxListSections: some View {
        Section {
            InboxClassControls(board: board, room: room)
                .id(room.inboxKey)
                .listRowInsets(EdgeInsets(top: 4, leading: 12, bottom: 4, trailing: 12))
        }
        Section {
            dmListRows
            classroomListRows
        }
        Section {
            DisclosureGroup(boardString("白板状态通知"), isExpanded: $boardStatusExpanded) {
                BoardStatusNotifyFields(board: board, room: room, refreshTrigger: statusRefreshTick)
            }
            .listRowInsets(EdgeInsets(top: 8, leading: 12, bottom: 8, trailing: 12))
        }
    }

    @ViewBuilder private var dmListRows: some View {
        HStack {
            sectionToggleRow(title: boardString("教师对话"), expanded: $dmExpanded, unread: hasUnreadDM)
            Button {
                showFriendsSheet = true
            } label: {
                Label(boardString("加好友"), systemImage: "person.badge.plus")
                    .font(.caption.weight(.medium))
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
        .listRowInsets(EdgeInsets(top: 8, leading: 12, bottom: 6, trailing: 12))
        if dmExpanded {
            if dmPeers.isEmpty && !loading {
                Text(boardString("暂无好友，点击右侧「加好友」添加教师"))
                    .font(.subheadline).foregroundStyle(.secondary)
                    .listRowInsets(EdgeInsets(top: 8, leading: 12, bottom: 8, trailing: 12))
            } else {
                ForEach(dmPeers) { peer in
                    NavigationLink(value: InboxRoute.dm(peer.id, peer.name)) { dmPeerRow(peer) }
                        .listRowInsets(EdgeInsets(top: 10, leading: 12, bottom: 10, trailing: 12))
                }
            }
        }
    }

    @ViewBuilder private var classroomListRows: some View {
        sectionToggleRow(title: boardString("班级对话"), expanded: $roomsExpanded, unread: hasUnreadRooms)
            .listRowInsets(EdgeInsets(top: 8, leading: 12, bottom: 6, trailing: 12))
        if roomsExpanded {
            if loading {
                ProgressView(boardString("正在读取"))
                    .listRowInsets(EdgeInsets(top: 8, leading: 12, bottom: 8, trailing: 12))
            }
            if !error.isEmpty {
                Label(error, systemImage: "exclamationmark.circle")
                    .listRowInsets(EdgeInsets(top: 8, leading: 12, bottom: 8, trailing: 12))
            } else if !loading && classrooms.isEmpty {
                Text(boardString("暂无授权班级")).foregroundStyle(.secondary)
                    .listRowInsets(EdgeInsets(top: 8, leading: 12, bottom: 8, trailing: 12))
            }
            ForEach(Self.sortClassrooms(classrooms)) { group in
                NavigationLink(value: InboxRoute.room(group.id)) { classroomRow(group) }
                    .listRowInsets(EdgeInsets(top: 10, leading: 12, bottom: 10, trailing: 12))
            }
        }
    }

    // Telegram 风格聊天室配色（浅色：淡蓝绿画布 + 淡绿发出 + 纯白收到；深色：深海蓝画布 + 蓝绿发出 + 深灰蓝收到）。
    private static func tgCanvas(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? Color(red: 14/255, green: 22/255, blue: 33/255)
                        : Color(red: 230/255, green: 238/255, blue: 244/255)
    }
    private static func tgOutgoing(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? Color(red: 43/255, green: 82/255, blue: 120/255)
                        : Color(red: 239/255, green: 253/255, blue: 222/255)
    }
    private static func tgIncoming(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? Color(red: 24/255, green: 37/255, blue: 51/255)
                        : Color.white
    }

    private func pollClassList() async {
        while !Task.isCancelled {
            do {
                try await Task.sleep(nanoseconds: 3_500_000_000)
                guard !refreshing else { continue }
                let session = room.token
                let snapshot = try await board.chatStates(room)
                guard !Task.isCancelled, !refreshing, room.token == session else { continue }
                if error == boardString("无法读取消息，请检查学校服务器和教室权限。") { error = "" }
                let ids = Set(snapshot.map { $0.source.base })
                let before = classrooms.map { ($0.id, $0.stamp) }
                let peerStamps = dmPeers.map { ($0.id, $0.stamp) }
                if let peers = try? await board.dmPeers(for: room), !Task.isCancelled, room.token == session {
                    dmPeers = peers
                }
                // 先处理撤权，再刷新变动的班级，打开中的对话自行维护分页。
                if directOnly && initialDM == nil && !ids.contains(initialRoom.base) { closeInbox(); return }
                if case .room(let open) = inboxPath.last, !ids.contains(open) { inboxPath.removeAll() }
                if let imageEntry, !ids.contains(imageEntry.source.base) { self.imageEntry = nil }
                classrooms.removeAll { !ids.contains($0.id) }
                for item in snapshot {
                    let source = item.source
                    guard !Task.isCancelled, !refreshing, room.token == session else { break }
                    if directOnly { continue }
                    if case .room(let open) = inboxPath.last, open == source.base { continue }
                    if let old = classrooms.first(where: { $0.id == source.base }),
                       old.stamp == item.stamp && old.source.label == source.label { continue }
                    let version = historyVersion
                    guard let entries = try? await board.inboxEntries(for: source, firstPage: true),
                          let replies = try? await board.replyHistory(for: source, firstPage: true),
                          !Task.isCancelled, !refreshing, version == historyVersion,
                          inboxPath.last != .room(source.base), room.token == session else { continue }
                    let group = ClassroomInbox(source: source, entries: entries.filter { !hiddenEntries.contains($0.id) },
                                               replies: replies, stamp: item.stamp)
                    if let index = classrooms.firstIndex(where: { $0.id == source.base }) { classrooms[index] = group }
                    else { classrooms.append(group) }
                    error = ""
                }
                guard !Task.isCancelled, !refreshing, room.token == session else { continue }
                if !before.elementsEqual(classrooms.map { ($0.id, $0.stamp) }, by: ==)
                    || !peerStamps.elementsEqual(dmPeers.map { ($0.id, $0.stamp) }, by: ==) {
                    InboxLocalCache.save(for: room, classrooms: classrooms, dmPeers: dmPeers)
                }
            } catch is CancellationError { return }
            catch { continue }
        }
    }

    private static func compactRowTime(_ date: Date) -> String {
        if Calendar.current.isDateInToday(date) {
            return date.formatted(date: .omitted, time: .shortened)
        }
        let fmt = DateFormatter()
        fmt.dateFormat = "M/d HH:mm"
        return fmt.string(from: date)
    }

    private func dmPeerRow(_ peer: TeacherDMPeer) -> some View {
        let isUnread = peer.unread(origin: room.serverOrigin, token: room.token)
        return HStack(spacing: 12) {
            AvatarView(origin: room.serverOrigin, target: AvatarCache.userTarget(peer.id), size: 46)
                .overlay(alignment: .topTrailing) {
                    if isUnread {
                        Circle().fill(Color.red).frame(width: 9, height: 9)
                            .overlay(Circle().stroke(Color(uiColor: .systemBackground), lineWidth: 1.5))
                            .offset(x: 3, y: -3)
                    }
                }
            VStack(alignment: .leading, spacing: 4) {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text(peer.name).font(.body.weight(.semibold)).lineLimit(1)
                    Spacer(minLength: 4)
                    if let date = peer.latestDate, !peer.latestPreview.isEmpty {
                        Text(Self.compactRowTime(date)).font(.footnote).foregroundStyle(.secondary)
                    }
                }
                if peer.latestDate != nil && !peer.latestPreview.isEmpty {
                    Text(peer.latestPreview).lineLimit(1).font(.body).foregroundStyle(.secondary)
                } else {
                    Text(boardString("开始教师对话")).font(.body).foregroundStyle(.secondary)
                }
            }
        }
        .padding(.vertical, 3)
        .accessibilityValue(isUnread ? boardString("未读") : "")
    }

    private func classroomRow(_ group: ClassroomInbox) -> some View {
        HStack(spacing: 12) {
            AvatarView(origin: group.source.serverOrigin, target: group.source.roomId.map(AvatarCache.roomTarget) ?? "", size: 46)
                .overlay(alignment: .topTrailing) {
                    if group.unread {
                        Circle().fill(Color.red).frame(width: 9, height: 9)
                            .overlay(Circle().stroke(Color(uiColor: .systemBackground), lineWidth: 1.5))
                            .offset(x: 3, y: -3)
                    }
                }
            VStack(alignment: .leading, spacing: 4) {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text(group.source.label).font(.body.weight(.semibold)).lineLimit(1)
                    Spacer(minLength: 4)
                    if let latest = group.conversation.last {
                        Text(Self.compactRowTime(latest.date)).font(.footnote).foregroundStyle(.secondary)
                    }
                }
                if let latest = group.conversation.last {
                    Text(latest.text).lineLimit(1).font(.body).foregroundStyle(.secondary)
                } else {
                    Text(boardString("打开历史对话")).font(.subheadline).foregroundStyle(.secondary)
                }
            }
        }
        .padding(.vertical, 3)
        .accessibilityValue(group.unread ? boardString("未读") : "")
    }

    @MainActor private struct ConversationView: View {
        @ObservedObject var board: BoardControl
        let id: URL
        @Binding var classrooms: [ClassroomInbox]
        @Binding var historyVersion: Int
        @State private var confirmClear = false
        @State private var clearIncoming: Int64 = 0
        @State private var clearOutgoing: Int64 = 0
        let refresh: () async -> Void
        let openImage: (InboxEntry) -> Void
        let remove: (InboxEntry) -> Void

        @Environment(\.boardFamily) private var family
        @Environment(\.colorScheme) private var scheme
        @Environment(\.scenePhase) private var phase
        @FocusState private var editing: Bool
        @StateObject private var dictation = TeacherDictation()
        @StateObject private var voice = ChatVoiceController()
        @State private var draft = ""
        @State private var selectingMessage: SelectableMessageItem?

        // 引用改变后，旧请求不能在下次打开时恢复。
        private func resetQuote(_ entry: InboxEntry?) {
            quoted = entry
            attempt = nil
            if let source = classroom?.source {
                UserDefaults.standard.removeObject(forKey: source.inboxKey + ".retry")
            }
        }

        // 只持久化用户编辑。点击发送时输入栏先收起，服务器确认前仍保留原文。
        private func editDraft(_ value: String) {
            guard let source = classroom?.source else { return }
            if value != draft {
                attempt = nil
                UserDefaults.standard.removeObject(forKey: source.inboxKey + ".retry")
            }
            draft = value
            let key = source.inboxKey + ".draft"
            if value.isEmpty { UserDefaults.standard.removeObject(forKey: key) }
            else { UserDefaults.standard.set(value, forKey: key) }
        }

        private func clearSentDraft(_ text: String, source: Connection) {
            let key = source.inboxKey + ".draft"
            if UserDefaults.standard.string(forKey: key) == text {
                UserDefaults.standard.removeObject(forKey: key)
                UserDefaults.standard.removeObject(forKey: source.inboxKey + ".retry")
            }
        }

        @State private var quoted: InboxEntry?
        @State private var attempt: InboxReplyAttempt?
        @State private var fullScreen = false
        @AppStorage("teacher.chat.alerts") private var alertFlags = 0
        @AppStorage("appearance.chatFont") private var chatFontSize: Double = 18
        @State private var showPlusAttachments = false
        @State private var sending = false
        @State private var uploadNote = ""
        @State private var pickedChatPhoto: PhotosPickerItem?
        @State private var pickingChatFile = false
        @State private var downloadingFileID: String?
        @State private var sharedFile: ChatFileShareItem?
        @State private var cleanupFileDir: URL?
        @State private var recallingReply: InboxReplyRecord?
        @State private var windowStatus = boardString("正在读取白板窗口状态…")
        @State private var status = ""
        @State private var statusTone = BoardNoticeTone.progress
        @State private var visibleCount = 30
        @State private var expanding = false
        @State private var lastAnchoredID: String?
        @State private var keyboardLift: CGFloat = 0

        private static func keyboardOverlap(from note: Notification) -> (height: CGFloat, duration: Double) {
            let duration = (note.userInfo?[UIResponder.keyboardAnimationDurationUserInfoKey] as? Double) ?? 0.25
            guard let end = note.userInfo?[UIResponder.keyboardFrameEndUserInfoKey] as? CGRect else {
                return (0, duration)
            }
            let scene = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first
            let win = scene?.windows.first { $0.isKeyWindow } ?? scene?.windows.first
            let screenH = win?.bounds.height ?? UIScreen.main.bounds.height
            let safeBottom = win?.safeAreaInsets.bottom ?? 0
            let raw = max(0, screenH - end.minY)
            return (raw > 20 ? max(0, raw - safeBottom) : 0, duration)
        }
        // 新首页与已有回复无交集时可能缺页，重置旧游标，避免把两段不连续的历史直接拼接。
        private func mergeReplies(_ recent: [InboxReplyRecord], at index: Int) {
            let previous = classrooms[index].replies ?? []
            if recent.count == 50, let boundary = recent.last?.id, previous.contains(where: { $0.id == boundary }) {
                classrooms[index].replies = recent + previous.filter { $0.id < boundary }
            } else {
                classrooms[index].replies = recent
                if recent.count == 50 { classrooms[index].complete = false }
            }
        }

        // 双向游标独立，响应到达时核对原页边界，防止清空后恢复旧消息。
        private func expandHistory() async {
            guard !expanding, let current = classroom,
                  let entries = current.entries, let replies = current.replies else { return }
            expanding = true
            defer { expanding = false }
            let version = historyVersion
            let source = current.source
            do {
                var incoming: [InboxEntry] = []
                var outgoing: [InboxReplyRecord] = []
                if let cursor = entries.last?.id {
                    incoming = try await board.inboxEntries(for: source, firstPage: true, cursor: cursor)
                }
                if let cursor = replies.last?.id {
                    outgoing = try await board.replyHistory(for: source, firstPage: true, cursor: cursor)
                }
                guard !Task.isCancelled, version == historyVersion,
                      let i = classrooms.firstIndex(where: { $0.id == id && $0.source.token == source.token }),
                      classrooms[i].entries?.last?.id == entries.last?.id,
                      classrooms[i].replies?.last?.id == replies.last?.id else { return }
                classrooms[i].entries?.append(contentsOf: incoming)
                classrooms[i].replies?.append(contentsOf: outgoing)
                classrooms[i].complete = incoming.count < 30 && outgoing.count < 50
                visibleCount += 30
            } catch { status = boardString("无法读取历史记录") }
        }
        private var classroom: ClassroomInbox? { classrooms.first { $0.id == id } }
        private var target: InboxEntry? { quoted ?? classroom?.entries?.max(by: { $0.id < $1.id }) }

        // 无白板来信时以 sourceID = 0 主动发往白板。
        private func send() async {
            let body = InboxReplyAttempt.body(draft)
            guard let source = classroom?.source, !sending, !dictation.listening, !voice.recording,
                  !body.isEmpty, draft.utf16.count <= 300 else { return }
            let previousID = quoted?.id ?? attempt?.sourceID
            let targetID = previousID ?? target?.id ?? 0
            let flags = fullScreen ? 0 : alertFlags
            var reply = InboxReplyAttempt(alerts: flags, sourceID: targetID, text: body, fullScreen: fullScreen)
            // 弹窗和提示音不参与服务端去重，单独切换提醒不能把重试变成新消息。
            if let old = attempt, old.sourceID == targetID, old.text == body, old.fullScreen == fullScreen {
                reply.nonce = old.nonce
            }
            // 与服务端去重键保持一致，成功回执丢失后即使重启也沿用同一请求编号。
            guard let encoded = try? JSONEncoder().encode(reply) else { return }
            UserDefaults.standard.set(encoded, forKey: source.inboxKey + ".retry")
            attempt = reply
            sending = true
            let originalDraft = draft
            draft = ""
            status = ""
            defer { sending = false }
            do {
                try await board.sendInboxReply(reply, to: source)
                if let data = UserDefaults.standard.data(forKey: source.inboxKey + ".retry"),
                   (try? JSONDecoder().decode(InboxReplyAttempt.self, from: data))?.nonce == reply.nonce {
                    clearSentDraft(originalDraft, source: source)
                }
                quoted = nil
                attempt = nil
                fullScreen = false
                statusTone = .success
                status = reply.fullScreen ? boardString("白板已确认全屏展示。") :
                    boardString("回复已保存，白板联网后可在发件窗口查看。")
                if let history = try? await board.replyHistory(for: source, firstPage: true),
                   let index = classrooms.firstIndex(where: { $0.id == id && $0.source.token == source.token }) {
                    mergeReplies(history, at: index)
                }
            } catch is InboxReplySourceExpired {
                draft = originalDraft
                UserDefaults.standard.removeObject(forKey: source.inboxKey + ".retry")
                quoted = nil
                attempt = nil
                statusTone = .error
                status = boardString("原消息已过期，请刷新对话后重试。")
            } catch {
                draft = originalDraft
                statusTone = .error
                status = (error as? BoardError)?.localizedDescription ??
                    boardString("回复未获确认，请检查连接、教室权限或服务端版本后重试。")
            }
        }

        // 统一处理语音、图片和普通文件的分块上传，完成后自动刷新回复历史并清理临时文件。
        private struct PendingMedia: Identifiable {
            let kind: String
            let filename: String
            let duration: Int
            let fileSize: Int64
            let url: URL
            let source: Connection
            var id: URL { url }
            var sizeLabel: String {
                if fileSize >= 1_048_576 { return String(format: "%.1f MB", Double(fileSize) / 1_048_576.0) }
                if fileSize >= 1024 { return String(format: "%.1f KB", Double(fileSize) / 1024.0) }
                return "\(max(0, fileSize)) B"
            }
        }
        @State private var review: PendingMedia?
        @State private var reviewError = ""
        // 照片和文件共用一次准备流程，直到确认页接管或任务失效。
        @State private var preparingAttachment = false
        @State private var reviewVersion = 0
        private func prepareReview(_ kind: String, _ filename: String, _ duration: Int, _ url: URL, fileSize: Int64 = 0) {
            guard let source = classroom?.source, review == nil, !sending else {
                try? FileManager.default.removeItem(at: url)
                return
            }
            let actualSize: Int64
            if fileSize > 0 {
                actualSize = fileSize
            } else if let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
                      let bytes = (attrs[.size] as? NSNumber)?.int64Value {
                actualSize = bytes
            } else {
                actualSize = 0
            }
            status = ""
            reviewError = ""
            voice.stopPlayback()
            review = PendingMedia(kind: kind, filename: filename, duration: duration, fileSize: actualSize, url: url, source: source)
        }

        // 取消时回收临时文件，确认后交给上传函数清理；独立 reviewError 避免污染主界面状态。
        private func reviewSheet(_ item: PendingMedia) -> some View {
            VStack(spacing: 18) {
                Text(item.source.label).font(.headline)
                if item.kind == "voice" {
                    let playing = voice.playingID == item.url.absoluteString
                    Button {
                        if playing { voice.stopPlayback() }
                        else {
                            do { reviewError = ""; try voice.preview(item.url) }
                            catch { reviewError = boardString("无法播放该语音。") }
                        }
                    } label: {
                        Label(boardString(playing ? "停止试听" : "试听") + " · " + String(item.duration) + "s", systemImage: playing ? "stop.fill" : "play.fill")
                    }.buttonStyle(BoardPressStyle(.bordered))
                } else {
                    if item.kind == "image", let photo = UIImage(contentsOfFile: item.url.path) {
                        Image(uiImage: photo).resizable().scaledToFit().frame(maxHeight: 260)
                    }
                    Text(item.fileSize > 0 ? "\(item.filename) · \(item.sizeLabel)" : item.filename).lineLimit(3)
                }
                if !reviewError.isEmpty { Text(reviewError).font(.footnote).foregroundStyle(.red) }
                HStack {
                    Button(boardString("取消")) {
                        voice.stopPlayback()
                        try? FileManager.default.removeItem(at: item.url)
                        reviewError = ""
                        review = nil
                    }.buttonStyle(BoardPressStyle(.bordered))
                    Button(boardString("确认发送")) {
                        voice.stopPlayback()
                        guard review?.url == item.url, classroom?.source.token == item.source.token,
                              classroom?.source.base == item.source.base else {
                            try? FileManager.default.removeItem(at: item.url)
                            reviewError = ""
                            review = nil
                            statusTone = .error
                            status = boardString("此教室连接已更改，请刷新白板消息。")
                            return
                        }
                        reviewError = ""
                        review = nil
                        Task { await sendMediaFile(kind: item.kind, filename: item.filename, duration: item.duration, fileURL: item.url, cleanupTemp: true) }
                    }.buttonStyle(BoardPressStyle(.prominent))
                }
            }.padding().interactiveDismissDisabled().presentationDetents([.large])
        }

        private func sendMediaFile(kind: String, filename: String, duration: Int, fileURL: URL, cleanupTemp: Bool) async {
            defer { if cleanupTemp { try? FileManager.default.removeItem(at: fileURL) } }
            guard let source = classroom?.source, !sending, !voice.recording else { return }
            let limit = kind == "image" ? 10 * 1024 * 1024 : (kind == "voice" ? 6 * 1024 * 1024 : 100 * 1024 * 1024)
            guard let attrs = try? FileManager.default.attributesOfItem(atPath: fileURL.path),
                  let fileSize = (attrs[.size] as? NSNumber)?.intValue, fileSize > 0 else {
                statusTone = .error
                status = boardString("无法读取所选文件。")
                return
            }
            guard fileSize <= limit else {
                statusTone = .error
                status = kind == "image" ? boardString("图片不能超过 10 MB。")
                    : (kind == "voice" ? boardString("语音不能超过 60 秒。") : boardString("文件不能超过 100 MB。"))
                return
            }
            let targetID = target?.id ?? 0
            let flags = fullScreen ? 0 : alertFlags
            let captionText = draft.utf16.count <= 300 ? draft : ""
            sending = true
            uploadNote = boardString("正在上传… %d%%", 0)
            status = ""
            defer {
                sending = false
                uploadNote = ""
            }
            do {
                guard board.rooms.contains(where: {
                    $0.base.host == source.base.host && $0.base.port == source.base.port && $0.token == source.token
                }) else { throw BoardError(boardString("此教室连接已更改，请刷新白板消息。")) }
                try await board.uploadChatMedia(room: source, sourceID: targetID, kind: kind, filename: filename,
                                                duration: duration, fileURL: fileURL, fileSize: fileSize,
                                                caption: captionText, flags: flags) { pct in
                    uploadNote = boardString("正在上传… %d%%", pct)
                }
                if !captionText.isEmpty {
                    clearSentDraft(captionText, source: source)
                    if draft == captionText { draft = "" }
                }
                quoted = nil
                attempt = nil
                statusTone = .success
                status = boardString("附件已发送，白板联网后可在发件窗口查看。")
                if let history = try? await board.replyHistory(for: source, firstPage: true),
                   let index = classrooms.firstIndex(where: { $0.id == id && $0.source.token == source.token }) {
                    mergeReplies(history, at: index)
                }
            } catch is InboxReplySourceExpired {
                quoted = nil
                attempt = nil
                statusTone = .error
                status = boardString("原消息已过期，请刷新对话后重试。")
            } catch {
                statusTone = .error
                status = (error as? BoardError)?.localizedDescription ??
                    boardString("发送附件失败，请检查连接或学校服务器版本。")
            }
        }

        // 相册图片兼容 HEIC 转 JPEG，并确保魔数与 10 MB 上限满足跨端白板与服务端要求。
        private static func prepareChatPhoto(_ raw: Data) throws -> (URL, String) {
            let bytes = [UInt8](raw.prefix(12))
            var directExt: String?
            if bytes.count >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
                directExt = "jpg"
            } else if bytes.count >= 8 && bytes.prefix(8).elementsEqual([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
                directExt = "png"
            } else if bytes.count >= 6 && (bytes.prefix(6).elementsEqual("GIF87a".utf8) || bytes.prefix(6).elementsEqual("GIF89a".utf8)) {
                directExt = "gif"
            } else if bytes.count >= 12 && bytes.prefix(4).elementsEqual("RIFF".utf8) && bytes[8..<12].elementsEqual("WEBP".utf8) {
                directExt = "webp"
            }
            let outData: Data
            let ext: String
            if let directExt, raw.count <= 10 * 1024 * 1024 {
                outData = raw
                ext = directExt
            } else {
                guard let image = UIImage(data: raw) else { throw BoardError(boardString("不支持该图片格式。")) }
                if let hi = image.jpegData(compressionQuality: 0.88), hi.count <= 10 * 1024 * 1024 {
                    outData = hi
                } else if let lo = image.jpegData(compressionQuality: 0.72), lo.count <= 10 * 1024 * 1024 {
                    outData = lo
                } else {
                    throw BoardError(boardString("图片不能超过 10 MB。"))
                }
                ext = "jpg"
            }
            let temp = FileManager.default.temporaryDirectory.appendingPathComponent("cb-photo-\(UUID().uuidString).\(ext)")
            try outData.write(to: temp, options: .atomic)
            return (temp, "photo.\(ext)")
        }

        private func handlePickedPhoto(_ item: PhotosPickerItem) async {
            guard let source = classroom?.source, !sending, review == nil, !preparingAttachment else { return }
            preparingAttachment = true
            reviewVersion += 1
            let version = reviewVersion
            defer { if version == reviewVersion { preparingAttachment = false } }
            statusTone = .progress
            status = boardString("正在准备图片…")
            do {
                guard let raw = try await item.loadTransferable(type: Data.self), !raw.isEmpty else {
                    throw BoardError(boardString("无法读取相册中的图片。"))
                }
                guard version == reviewVersion, source.token == classroom?.source.token,
                      source.base == classroom?.source.base, !Task.isCancelled else { return }
                let (url, name) = try Self.prepareChatPhoto(raw)
                prepareReview("image", name, 0, url)
            } catch {
                guard version == reviewVersion, source.token == classroom?.source.token,
                      source.base == classroom?.source.base, !Task.isCancelled else { return }
                statusTone = .error
                status = (error as? BoardError)?.message ?? boardString("无法读取相册中的图片。")
            }
        }

        // 在后台线程校验 100 MB 上限并复制临时文件，避免主线程卡顿；返回后核对 reviewVersion 与教室连接，失效立即删盘。
        private func handlePickedFile(_ result: Result<URL, Error>) async {
            guard let source = classroom?.source, !sending, review == nil, !preparingAttachment else { return }
            preparingAttachment = true
            reviewVersion += 1
            let version = reviewVersion
            defer { if version == reviewVersion { preparingAttachment = false } }
            statusTone = .progress
            status = boardString("正在准备文件…")
            do {
                let pickedURL = try result.get()
                let (tempURL, filename, fileSize) = try await Task.detached(priority: .userInitiated) { () -> (URL, String, Int64) in
                    let scoped = pickedURL.startAccessingSecurityScopedResource()
                    defer { if scoped { pickedURL.stopAccessingSecurityScopedResource() } }
                    let limit: Int64 = 100 * 1024 * 1024
                    if let values = try? pickedURL.resourceValues(forKeys: [.fileSizeKey]),
                       let knownSize = values.fileSize {
                        if knownSize <= 0 { throw BoardError(boardString("无法读取所选文件。")) }
                        if Int64(knownSize) > limit { throw BoardError(boardString("文件不能超过 100 MB。")) }
                    }
                    let name = pickedURL.lastPathComponent.isEmpty ? "file.bin" : pickedURL.lastPathComponent
                    let dest = FileManager.default.temporaryDirectory.appendingPathComponent("cb-file-\(UUID().uuidString)")
                    do {
                        try FileManager.default.copyItem(at: pickedURL, to: dest)
                    } catch {
                        // 文件提供器中途失败可能留下未完成的副本。
                        try? FileManager.default.removeItem(at: dest)
                        throw BoardError(boardString("无法读取所选文件。"))
                    }
                    let attrs = try? FileManager.default.attributesOfItem(atPath: dest.path)
                    let actualSize = (attrs?[.size] as? NSNumber)?.int64Value ?? 0
                    if actualSize <= 0 {
                        try? FileManager.default.removeItem(at: dest)
                        throw BoardError(boardString("无法读取所选文件。"))
                    }
                    if actualSize > limit {
                        try? FileManager.default.removeItem(at: dest)
                        throw BoardError(boardString("文件不能超过 100 MB。"))
                    }
                    return (dest, name, actualSize)
                }.value
                guard version == reviewVersion, source.token == classroom?.source.token,
                      source.base == classroom?.source.base, !Task.isCancelled else {
                    try? FileManager.default.removeItem(at: tempURL)
                    return
                }
                prepareReview("file", filename, 0, tempURL, fileSize: fileSize)
            } catch {
                guard version == reviewVersion, source.token == classroom?.source.token,
                      source.base == classroom?.source.base, !Task.isCancelled else { return }
                if (error as NSError).code == NSUserCancelledError {
                    if status == boardString("正在准备文件…") { status = "" }
                    return
                }
                statusTone = .error
                status = (error as? BoardError)?.message ?? boardString("无法读取所选文件。")
            }
        }

        private func downloadAndShareFile(_ media: ChatMediaRef) async {
            guard downloadingFileID == nil, let source = classroom?.source else { return }
            downloadingFileID = media.id
            status = ""
            defer { downloadingFileID = nil }
            do {
                let data = try await board.downloadChatMedia(media, from: source)
                let dir = FileManager.default.temporaryDirectory.appendingPathComponent("cb-dl-\(UUID().uuidString)", isDirectory: true)
                try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                let clean = media.filename.replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "\\", with: "_")
                let dest = dir.appendingPathComponent(clean.isEmpty ? "attachment.bin" : clean)
                try data.write(to: dest, options: .atomic)
                if let old = cleanupFileDir { try? FileManager.default.removeItem(at: old) }
                cleanupFileDir = dir
                sharedFile = ChatFileShareItem(url: dest, cleanupDir: dir)
            } catch {
                statusTone = .error
                status = (error as? BoardError)?.localizedDescription ?? boardString("下载文件失败，请重试。")
            }
        }

        private func recall(_ reply: InboxReplyRecord) async {
            guard reply.mine, !sending, let source = classroom?.source else { return }
            sending = true
            status = ""
            defer { sending = false }
            do {
                try await board.recallInboxReply(reply.id, in: source)
                if let mid = reply.media?.id, voice.playingID == mid || voice.loadingID == mid {
                    voice.stopPlayback()
                }
                historyVersion += 1
                if let index = classrooms.firstIndex(where: { $0.id == id && $0.source.token == source.token }) {
                    classrooms[index].replies?.removeAll { $0.id == reply.id }
                }
                statusTone = .success
                status = boardString("消息已撤回。")
                if let history = try? await board.replyHistory(for: source, firstPage: true),
                   let index = classrooms.firstIndex(where: { $0.id == id && $0.source.token == source.token }) {
                    mergeReplies(history, at: index)
                }
            } catch {
                statusTone = .error
                status = (error as? BoardError)?.localizedDescription ?? boardString("撤回失败，请检查连接后重试。")
            }
        }

        private func clearConversation() async {
            guard !sending, let source = classroom?.source else { return }
            voice.stopAll()
            sending = true
            defer { sending = false }
            do {
                let cursor = String(clearIncoming) + ":" + String(clearOutgoing)
                let ack = try await board.call(source, "chatclear", cursor, observing: true, allowLocal: false)
                guard ack == "cleared" else { throw BoardError(ack) }
                historyVersion += 1
                if let index = classrooms.firstIndex(where: { $0.id == id && $0.source.token == source.token }) {
                    classrooms[index].entries?.removeAll { $0.id <= clearIncoming }
                    classrooms[index].replies?.removeAll { $0.id <= clearOutgoing }
                }
                resetQuote(nil)
                status = ""
                await refresh()
            } catch {
                statusTone = .error
                status = boardString("清空失败，请检查连接或更新学校服务器。")
            }
        }

        // 发件窗口状态和回复回执独立变化。只有回复摘要变化后才需要重新读取多页历史。
        private func pollWindow() async {
            guard let source = classroom?.source, phase == .active else { return }
            windowStatus = boardString("正在读取白板窗口状态…")
            var lastStamp: String?
            while !Task.isCancelled {
                let value = await board.inboxReplyWindow(for: source)
                guard !Task.isCancelled else { return }
                windowStatus = value
                let version = historyVersion
                let prevEntries = classroom?.entries
                // 从最新页读到旧页首，补齐离线期间超过一页的来信。
                let head = prevEntries?.first?.id ?? 0
                // 对话页打开期间同步轮询白板发来的新消息，避免白板发新消息后界面不刷新。
                if !sending, !expanding,
                   let freshEntries = try? await board.inboxEntries(for: source, after: max(0, head - 1), firstPage: head == 0),
                   version == historyVersion, !Task.isCancelled, !sending, !expanding,
                   let index = classrooms.firstIndex(where: { $0.id == id && $0.source.token == source.token }),
                   classrooms[index].entries?.count == prevEntries?.count,
                   classrooms[index].entries?.first?.id == prevEntries?.first?.id {
                    // 已覆盖区间以服务器为准，短页表示读到底，清空后不再拼回旧记录。
                    let boundary = freshEntries.count % 30 == 0 ? freshEntries.last?.id ?? 0 : 0
                    let existing = prevEntries ?? []
                    let merged = freshEntries + existing.filter { $0.id < boundary }
                    if prevEntries == nil || !existing.map(\.id).elementsEqual(merged.map(\.id)) {
                        classrooms[index].entries = merged
                        if boundary > 0 { classrooms[index].complete = false }
                    }
                }
                let stamp = try? await board.call(source, "replyhistory", "stamp", observing: true)
                let previous = classroom?.replies
                let loaded = previous?.count ?? 0
                if !sending, !expanding, stamp == nil || stamp != lastStamp,
                   let history = try? await board.refreshedReplies(for: source, loaded: loaded),
                   version == historyVersion, !Task.isCancelled, !sending, !expanding,
                   let index = classrooms.firstIndex(where: { $0.id == id && $0.source.token == source.token }),
                   classrooms[index].replies?.count == previous?.count,
                   classrooms[index].replies?.first?.id == previous?.first?.id {
                    classrooms[index].replies = history
                    if !history.isEmpty && history.count % 50 == 0 { classrooms[index].complete = false }
                    lastStamp = stamp
                }
                if !Task.isCancelled, !sending, !expanding,
                   let index = classrooms.firstIndex(where: { $0.id == id && $0.source.token == source.token && $0.awaitingHistory }) {
                    classrooms[index].awaitingHistory = false
                }
                do { try await Task.sleep(nanoseconds: 2_500_000_000) } catch { return }
            }
        }

        private func dismissKeyboard() {
            if editing {
                editing = false
            } else {
                UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
            }
        }

        var body: some View {
            let items = classroom?.conversation ?? []
            VStack(spacing: 0) {
                ScrollViewReader { proxy in
                    ScrollView {
                        // 对话页已按 visibleCount 分页，关闭系统键盘避让改由 keyboardLift 与键盘动画同帧驱动，确保历史消息随键盘同步起落。
                        VStack(spacing: 8) {
                            if let classroom {
                                if classroom.awaitingHistory {
                                    ProgressView(boardString("正在读取"))
                                } else {
                                    if classroom.entries == nil { unavailable("未能读取该班消息") }
                                    if classroom.replies == nil { unavailable("未能读取该班回复记录") }
                                }
                                if items.isEmpty && classroom.entries != nil && classroom.replies != nil {
                                    unavailable("暂无对话")
                                }
                                if !classroom.complete && classroom.entries != nil && classroom.replies != nil && ((classroom.entries?.count ?? 0) >= 30 || (classroom.replies?.count ?? 0) >= 50) {
                                    Button { Task { await expandHistory() } } label: { Image(systemName: "ellipsis") }
                                        .disabled(expanding).accessibilityLabel("加载更早的消息")
                                } else if items.count > visibleCount {
                                    Button { visibleCount += 30 } label: { Image(systemName: "ellipsis") }
                                        .accessibilityLabel("加载更早的消息")
                                }
                                ForEach(items.suffix(visibleCount)) { message in bubble(message) }
                            } else {
                                unavailable("暂无授权班级")
                            }
                            Color.clear.frame(height: 1).id("conversation-end").accessibilityHidden(true)
                        }
                        .padding(16)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .contentShape(Rectangle())
                        .onTapGesture { dismissKeyboard() }
                    }
                    .boardBottomAnchoredScroll()
                    .scrollDismissesKeyboard(.interactively)
                    .task(id: items.last?.id) {
                        guard let latest = items.last?.id else { return }
                        let previous = lastAnchoredID
                        lastAnchoredID = latest
                        if #available(iOS 17.0, *) {
                            guard previous != nil && previous != latest else { return }
                        } else {
                            guard previous != latest else { return }
                        }
                        await Task.yield()
                        if !Task.isCancelled {
                            var tx = Transaction()
                            tx.disablesAnimations = (previous == nil)
                            withTransaction(tx) { proxy.scrollTo("conversation-end", anchor: .bottom) }
                        }
                    }
                    .onReceive(NotificationCenter.default.publisher(for: UIResponder.keyboardWillChangeFrameNotification)) { note in
                        let kb = Self.keyboardOverlap(from: note)
                        guard abs(keyboardLift - kb.height) >= 0.5 else { return }
                        withAnimation(.easeOut(duration: max(0.18, kb.duration))) {
                            keyboardLift = kb.height
                            if kb.height > 0 {
                                proxy.scrollTo("conversation-end", anchor: .bottom)
                            }
                        }
                    }
                    .onReceive(NotificationCenter.default.publisher(for: UIResponder.keyboardWillHideNotification)) { note in
                        guard keyboardLift >= 0.5 else { return }
                        let duration = (note.userInfo?[UIResponder.keyboardAnimationDurationUserInfoKey] as? Double) ?? 0.25
                        withAnimation(.easeOut(duration: max(0.18, duration))) {
                            keyboardLift = 0
                        }
                    }
                    .refreshable { await refresh() }
                }
                if classroom != nil {
                    composer.disabled(preparingAttachment)
                }
            }
            .padding(.bottom, keyboardLift)
            .ignoresSafeArea(.keyboard, edges: .bottom)
            .background(NativeInbox.tgCanvas(scheme).ignoresSafeArea())
            .boardBar()
            .navigationTitle(classroom?.source.label ?? boardString("班级对话"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .principal) {
                    VStack(spacing: 1) {
                        Text(classroom?.source.label ?? boardString("班级对话"))
                            .font(.headline).lineLimit(1)
                        if !windowStatus.isEmpty {
                            Text(windowStatus)
                                .font(.caption2).foregroundStyle(.secondary).lineLimit(1)
                        }
                    }
                    .onTapGesture { dismissKeyboard() }
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button(role: .destructive) {
                        clearIncoming = classroom?.entries?.map { $0.id }.max() ?? 0
                        clearOutgoing = classroom?.replies?.map { $0.id }.max() ?? 0
                        confirmClear = true
                    } label: {
                        Label(boardString("清空对话"), systemImage: "trash")
                    }.disabled(items.isEmpty || sending || classroom?.entries == nil || classroom?.replies == nil)
                }
            }
            .alert(boardString("清空对话"), isPresented: $confirmClear) {
                Button(boardString("取消"), role: .cancel) {}
                Button(boardString("清空对话"), role: .destructive) { Task { await clearConversation() } }
            } message: {
                Text(boardString("当前班级的对话会从此账号的所有设备移除，白板和其他账号保留记录。"))
            }
            .alert(boardString("撤回这条消息？"), isPresented: Binding(
                get: { recallingReply != nil },
                set: { if !$0 { recallingReply = nil } }
            ), presenting: recallingReply) { reply in
                Button(boardString("撤回"), role: .destructive) { Task { await recall(reply) } }
                Button(boardString("取消"), role: .cancel) {}
            } message: { _ in
                Text(boardString("撤回后白板和各控制端将不再显示，附带语音、图片或文件也会同时删除。"))
            }
            .fileImporter(isPresented: $pickingChatFile, allowedContentTypes: [.data]) { result in
                Task { await handlePickedFile(result) }
            }
            .onChange(of: pickedChatPhoto) { item in
                guard let item else { return }
                pickedChatPhoto = nil
                Task { await handlePickedPhoto(item) }
            }
            .sheet(item: $review) { item in reviewSheet(item) }
            .sheet(item: $selectingMessage) { item in SelectableMessageSheet(text: item.text) }
            .sheet(item: $sharedFile, onDismiss: {
                if let dir = cleanupFileDir {
                    try? FileManager.default.removeItem(at: dir)
                    cleanupFileDir = nil
                }
            }) { item in
                ChatFileShareSheet(url: item.url)
            }
            // 对话已经呈现的来信不再补弹，其他班级仍由原轮询补收。
            .onAppear {
                if !sending, let source = classroom?.source {
                    draft = UserDefaults.standard.string(forKey: source.inboxKey + ".draft") ?? ""
                    if let data = UserDefaults.standard.data(forKey: source.inboxKey + ".retry"),
                       let pending = try? JSONDecoder().decode(InboxReplyAttempt.self, from: data),
                       pending.text == InboxReplyAttempt.body(draft) {
                        attempt = pending
                        fullScreen = pending.fullScreen
                    }
                }
            }
            .task(id: phase == .active ? classroom?.entries?.first?.id : nil) {
                guard let latest = classroom?.entries?.first, !Task.isCancelled else { return }
                let key = latest.source.inboxKey
                let seen = UserDefaults.standard.string(forKey: key + ".seen").flatMap { Int64($0) } ?? 0
                if phase == .active && latest.id > seen {
                    UserDefaults.standard.set(String(latest.id), forKey: key + ".seen")
                }
                let saved = UserDefaults.standard.string(forKey: key).flatMap { Int64($0) } ?? 0
                if latest.id > saved { UserDefaults.standard.set(String(latest.id), forKey: key) }
            }
            .task(id: phase) { await pollWindow() }
            .onDisappear {
                dictation.cancel()
                voice.stopAll()
                reviewVersion += 1
                preparingAttachment = false
                if let pending = review { try? FileManager.default.removeItem(at: pending.url); review = nil }
                if let dir = cleanupFileDir {
                    try? FileManager.default.removeItem(at: dir)
                    cleanupFileDir = nil
                }
            }
            .onChange(of: phase) {
                if $0 == .background {
                    dictation.cancel()
                    voice.stopAll()
                }
            }
        }

        private var composer: some View {
            let canSend = !(sending || dictation.listening || voice.recording || InboxReplyAttempt.body(draft).isEmpty || draft.utf16.count > 300)
            return VStack(alignment: .leading, spacing: 5) {
                if let quoted {
                    HStack(spacing: 6) {
                        Text(boardString("引用 #%@ · %@", String(quoted.id), quoted.text))
                            .font(.caption).foregroundStyle(.secondary).lineLimit(1)
                        Spacer(minLength: 0)
                        Button {
                            resetQuote(nil)
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .font(.subheadline).foregroundStyle(.secondary)
                                .frame(minWidth: 28, minHeight: 24)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(boardString("取消引用"))
                        .disabled(sending)
                    }
                }
                // 发图片/发语音/发文件收进「+」按钮，点击展开紧凑工具栏；减少输入区周围空白。
                if voice.recording {
                    HStack(spacing: 12) {
                        Button {
                            if let (url, sec) = voice.finishRecording(onError: { msg in
                                statusTone = .error; status = msg
                            }) {
                                prepareReview("voice", "voice.wav", sec, url)
                            }
                        } label: {
                            Label(boardString("结束录音 %d秒", voice.elapsed), systemImage: "stop.circle.fill")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(Color.white)
                                .padding(.horizontal, 12).padding(.vertical, 6)
                                .background(Color.red, in: Capsule())
                        }
                        .buttonStyle(.plain)
                        Button(boardString("取消")) {
                            voice.cancelRecording()
                        }
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .buttonStyle(.plain)
                        Spacer(minLength: 0)
                    }
                } else {
                    HStack(spacing: 6) {
                        ReplyAlertToggles(flags: $alertFlags, display: $fullScreen)
                            .disabled(sending || voice.recording)
                        Spacer(minLength: 4)
                        if let room = classroom?.source {
                            ReplyWindowCloseButton(board: board, room: room, status: $windowStatus) { err in
                                statusTone = .error; status = err
                            }
                            .id(room.base).disabled(sending)
                        }
                    }
                    if showPlusAttachments {
                        HStack(spacing: 8) {
                            PhotosPicker(selection: $pickedChatPhoto, matching: .images) {
                                HStack(spacing: 5) {
                                    Image(systemName: "photo.on.rectangle")
                                    Text(boardString("发图片"))
                                }
                                .font(.subheadline.weight(.medium)).foregroundStyle(.tint)
                                .lineLimit(1).minimumScaleFactor(0.85)
                                .frame(maxWidth: .infinity, minHeight: 34)
                                .background(BoardPalette.surface, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                            }
                            .buttonStyle(.plain)
                            .disabled(sending || dictation.listening)
                            Button {
                                showPlusAttachments = false
                                dismissKeyboard()
                                status = ""
                                voice.startRecording(onAutoFinish: { url, sec in
                                    prepareReview("voice", "voice.wav", sec, url)
                                }, onError: { msg in
                                    statusTone = .error; status = msg
                                })
                            } label: {
                                HStack(spacing: 5) {
                                    Image(systemName: "waveform")
                                    Text(boardString("发语音"))
                                }
                                .font(.subheadline.weight(.medium)).foregroundStyle(.tint)
                                .lineLimit(1).minimumScaleFactor(0.85)
                                .frame(maxWidth: .infinity, minHeight: 34)
                                .background(BoardPalette.surface, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                            }
                            .buttonStyle(.plain)
                            .disabled(sending || dictation.listening)
                            Button {
                                showPlusAttachments = false
                                dismissKeyboard()
                                pickingChatFile = true
                            } label: {
                                HStack(spacing: 5) {
                                    Image(systemName: "paperclip")
                                    Text(boardString("发文件"))
                                }
                                .font(.subheadline.weight(.medium)).foregroundStyle(.tint)
                                .lineLimit(1).minimumScaleFactor(0.85)
                                .frame(maxWidth: .infinity, minHeight: 34)
                                .background(BoardPalette.surface, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                            }
                            .buttonStyle(.plain)
                            .disabled(sending || dictation.listening)
                        }
                        .padding(.vertical, 2)
                    }
                }
                // 左侧「+」与听写按钮、中间紧凑输入框、右侧发送按钮。
                HStack(alignment: .bottom, spacing: 6) {
                    Button {
                        withAnimation(.easeOut(duration: 0.16)) { showPlusAttachments.toggle() }
                    } label: {
                        Image(systemName: showPlusAttachments ? "xmark.circle.fill" : "plus.circle.fill")
                            .font(.title3.weight(.medium))
                            .foregroundStyle(Color.accentColor)
                            .frame(width: 32, height: 34)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(boardString("更多附件"))
                    .disabled(sending || voice.recording)
                    Button {
                        dismissKeyboard()
                        dictation.toggle { editDraft(TeacherDictation.appended($0, to: draft, limit: 300)) }
                    } label: {
                        Image(systemName: dictation.listening ? "mic.fill" : "mic")
                            .font(.body.weight(.medium))
                            .foregroundStyle(dictation.listening ? Color.red : Color.accentColor)
                            .frame(width: 28, height: 34)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(dictation.listening ? boardString("结束听写") : boardString("语音转文字"))
                    .disabled(sending || voice.recording)
                    ZStack(alignment: .bottomTrailing) {
                        TextField(target == nil ? boardString("输入消息（主动发往白板）") : boardString("输入回复"),
                                  text: Binding(get: { draft }, set: { value in editDraft(value) }), axis: .vertical)
                            .font(.system(size: chatFontSize))
                            .lineLimit(1...4)
                            .padding(.horizontal, 12).padding(.vertical, 10)
                            .padding(.trailing, draft.isEmpty ? 0 : 40)
                            .background(BoardPalette.surface, in: RoundedRectangle(cornerRadius: 11, style: .continuous))
                            .focused($editing).disabled(sending || voice.recording)
                        if !draft.isEmpty {
                            Text("\(draft.utf16.count)/300")
                                .font(.caption2).monospacedDigit()
                                .foregroundStyle(draft.utf16.count > 300 ? Color.red : Color.secondary)
                                .padding(.trailing, 7).padding(.bottom, 5)
                                .allowsHitTesting(false)
                        }
                    }
                    Button {
                        dismissKeyboard()
                        Task { await send() }
                    } label: {
                        Image(systemName: "paperplane.fill")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(Color.white)
                            .frame(width: 36, height: 34)
                            .background(family.action.opacity(canSend ? 1 : 0.42), in: RoundedRectangle(cornerRadius: 11, style: .continuous))
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(fullScreen ? boardString("发送全屏回复") : boardString("发送回复"))
                    .disabled(!canSend)
                }
                .boardGeometryGroup()
                if sending {
                    ProgressView(uploadNote.isEmpty ? boardString("正在发送…") : uploadNote)
                        .controlSize(.small).font(.caption)
                } else if !dictation.status.isEmpty {
                    Text(dictation.status).font(.caption).foregroundStyle(.secondary)
                } else if !status.isEmpty {
                    Text(status).font(.caption).foregroundStyle(statusTone.color(scheme))
                }
            }
            .padding(.horizontal, 12).padding(.top, 6).padding(.bottom, 10)
            .background { BoardActionBar() }
        }

        private func unavailable(_ title: String) -> some View {
            Text(boardString(title)).font(.footnote).foregroundStyle(.secondary)
                .frame(maxWidth: .infinity)
        }

        @ViewBuilder
        private func mediaButtons(for message: ConversationMessage) -> some View {
            let media: ChatMediaRef? = {
                switch message {
                case .received(let entry): return entry.media
                case .sent(let reply): return reply.media
                }
            }()
            if let media, let room = classroom?.source {
                if media.isImage {
                    let photo: InboxEntry = {
                        switch message {
                        case .received(let entry): return entry
                        case .sent(let reply): return InboxEntry(id: -reply.id, source: room, date: reply.date, text: reply.text, hasImage: true, media: media)
                        }
                    }()
                    Button { openImage(photo) } label: { ChatThumbnail(board: board, entry: photo) }
                        .buttonStyle(BoardPressStyle(.bordered))
                } else if media.isVoice {
                    let isPlaying = voice.playingID == media.id
                    let isLoading = voice.loadingID == media.id
                    Button {
                        voice.togglePlayback(media: media, room: room, board: board) { msg in
                            statusTone = .error; status = msg
                        }
                    } label: {
                        if isLoading {
                            Label(boardString("正在加载语音…"), systemImage: "waveform")
                        } else if isPlaying {
                            Label(boardString("停止播放"), systemImage: "stop.fill")
                        } else {
                            Label(boardString("播放语音 (%d秒)", max(1, media.duration)), systemImage: "play.fill")
                        }
                    }.buttonStyle(BoardPressStyle(.bordered))
                } else if media.isFile {
                    let isDownloading = downloadingFileID == media.id
                    Button {
                        Task { await downloadAndShareFile(media) }
                    } label: {
                        Label(isDownloading ? boardString("正在下载…")
                              : boardString("下载文件 · %@ (%@)", media.filename, media.sizeLabel),
                              systemImage: "arrow.down.doc")
                    }
                    .buttonStyle(BoardPressStyle(.bordered))
                    .disabled(downloadingFileID != nil)
                }
            } else if case .received(let entry) = message, entry.hasImage {
                Button { openImage(entry) } label: {
                    ChatThumbnail(board: board, entry: entry)
                }.buttonStyle(BoardPressStyle(.bordered))
            }
        }

        private func bubble(_ message: ConversationMessage) -> some View {
            let avOrigin = classroom?.source.serverOrigin
            let roomAvTarget = classroom?.source.roomId.map(AvatarCache.roomTarget) ?? ""
            let selfAvTarget = AvatarCache.userTarget(board.signedInUser)
            return HStack(alignment: .top, spacing: 8) {
                if message.outgoing {
                    Spacer(minLength: 28)
                } else {
                    AvatarView(origin: avOrigin, target: roomAvTarget, size: 34)
                        .padding(.top, 14)
                }
                VStack(alignment: message.outgoing ? .trailing : .leading, spacing: 2) {
                    let isGroup: Bool = {
                        if case .received(let entry) = message { return entry.broadcast }
                        return false
                    }()
                    Text(boardString(message.outgoing ? "已发送" : "收到") + " · " + message.date.formatted())
                        .font(.caption2).foregroundStyle(.secondary)
                    HStack(alignment: .bottom, spacing: 6) {
                        VStack(alignment: .leading, spacing: 3) {
                            if !message.text.isEmpty {
                                MessageBodyText(text: message.text, allowContextMenu: false)
                                    .font(.system(size: chatFontSize))
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            mediaButtons(for: message)
                        }
                        .padding(.horizontal, 14).padding(.vertical, 8)
                        .background(message.outgoing ? NativeInbox.tgOutgoing(scheme) : NativeInbox.tgIncoming(scheme),
                                    in: RoundedRectangle(cornerRadius: 14))
                        .contentShape(RoundedRectangle(cornerRadius: 14))
                        .contextMenu {
                            if case .received(let entry) = message {
                                Button {
                                    resetQuote(entry)
                                    editing = true
                                } label: {
                                    Label(boardString("引用"), systemImage: "quote.bubble")
                                }
                                .disabled(sending)
                            }
                            if !message.text.isEmpty {
                                Button {
                                    UIPasteboard.general.string = message.text
                                    statusTone = .success
                                    status = boardString("已复制")
                                } label: {
                                    Label(boardString("复制"), systemImage: "doc.on.doc")
                                }
                                Button {
                                    selectingMessage = SelectableMessageItem(text: message.text)
                                } label: {
                                    Label(boardString("选择文字"), systemImage: "selection.pin.in.out")
                                }
                            }
                            if case .sent(let reply) = message, reply.mine && Date().timeIntervalSince(reply.date) <= 180 {
                                Button(role: .destructive) {
                                    recallingReply = reply
                                } label: {
                                    Label(boardString("撤回"), systemImage: "arrow.uturn.backward")
                                }
                                .disabled(sending)
                            }
                            if case .received(let entry) = message {
                                Button(role: .destructive) {
                                    remove(entry)
                                } label: {
                                    Label(boardString("删除"), systemImage: "trash")
                                }
                            }
                        }
                        if isGroup {
                            Text(boardString("群消息"))
                                .font(.caption2)
                                .foregroundStyle(Color.secondary.opacity(0.75))
                                .fixedSize()
                                .padding(.bottom, 2)
                        }
                    }
                    if case .sent(let reply) = message {
                        Text(reply.sourceID == "0"
                             ? boardString("%@ · 主动消息", reply.deliveryStatus)
                             : boardString("%@ · 原消息 #%@", reply.deliveryStatus, reply.sourceID))
                            .font(.caption2).foregroundStyle(.secondary)
                    }
                }
                if message.outgoing {
                    AvatarView(origin: avOrigin, target: selfAvTarget, size: 34)
                        .padding(.top, 14)
                } else {
                    Spacer(minLength: 28)
                }
            }.id(message.id)
        }
    }

    private func refresh() async {
        guard !refreshing else { return }
        refreshing = true
        statusRefreshTick &+= 1
        defer { loading = false; refreshing = false }
        do {
            let version = historyVersion
            var groups: [ClassroomInbox] = []
            let session = room.token
            if let avOrigin = room.serverOrigin, !session.isEmpty {
                Task { await AvatarCache.shared.sync(board: board, origin: avOrigin, token: session) }
            }
            if board.signedInUser.isEmpty {
                Task { await board.refreshAccountInfo() }
            }
            if let peers = try? await board.dmPeers(for: room), session == room.token {
                dmPeers = peers
            }
            let snapshot = try await board.chatStates(room)
            guard session == room.token else { return }
            // 手动刷新同样先处理撤权，避免在读取其他班历史时仍停留在失效的对话。
            let ids = Set(snapshot.map { $0.source.base })
            if case .room(let open) = inboxPath.last, !ids.contains(open) { inboxPath.removeAll() }
            if let imageEntry, !ids.contains(imageEntry.source.base) { self.imageEntry = nil }
            classrooms.removeAll { !ids.contains($0.id) || $0.source.token != session }
            // 只等待目标班首屏。其余授权班级保留入口和空摘要，由列表轮询补齐。
            let direct = noticeClose != nil && !routedNotice && initialDM == nil && ids.contains(initialRoom.base)
            let cached = await InboxLocalCache.load(for: room).classrooms
            guard !Task.isCancelled, session == room.token, version == historyVersion else { return }
            for item in snapshot {
                let source = item.source
                if direct && source.base != initialRoom.base {
                    groups.append(ClassroomInbox(source: source, entries: nil, replies: nil, awaitingHistory: true))
                    continue
                }
                if !item.stamp.isEmpty, let old = cached.first(where: { $0.id == source.base && $0.stamp == item.stamp }) {
                    groups.append(ClassroomInbox(source: source, entries: old.entries, replies: old.replies, stamp: item.stamp))
                    continue
                }
                let entries = try? await board.inboxEntries(for: source, firstPage: true)
                try Task.checkCancellation()
                let replies = try? await board.replyHistory(for: source, firstPage: true)
                try Task.checkCancellation()
                groups.append(ClassroomInbox(source: source, entries: entries, replies: replies, stamp: entries == nil || replies == nil ? "" : item.stamp))
            }
            for index in groups.indices {
                groups[index].entries?.removeAll { hiddenEntries.contains($0.id) }
            }
            guard version == historyVersion, session == room.token else { return }
            classrooms = groups
            InboxLocalCache.save(for: room, classrooms: classrooms, dmPeers: dmPeers)
            // 仅首次有效授权快照可以自动进对话，用户返回列表后刷新不得再次跳转。
            if noticeClose != nil && !routedNotice && !Task.isCancelled {
                routedNotice = true
                if let dm = initialDM { inboxPath = [.dm(dm.id, dm.name)] }
                else if ids.contains(initialRoom.base) { inboxPath = [.room(initialRoom.base)] }
            }
            error = ""
        } catch {
            if !Task.isCancelled {
                // 断网时保留同一账号的最后一次有效列表，恢复后以新授权快照为准。
                classrooms.removeAll { $0.source.token != room.token }
                self.error = boardString("无法读取消息，请检查学校服务器和教室权限。")
            }
        }
    }

    // 按双向消息时间降序，空班保留授权顺序。
    private static func sortClassrooms(_ groups: [ClassroomInbox]) -> [ClassroomInbox] {
        groups.enumerated().sorted { a, b in
            switch (a.element.latestActivity, b.element.latestActivity) {
            case let (la?, lb?):
                if la.date != lb.date { return la.date > lb.date }
                if la.id != lb.id { return la.id > lb.id }
                return a.offset < b.offset
            case (_?, nil): return true
            case (nil, _?): return false
            case (nil, nil): return a.offset < b.offset
            }
        }.map(\.element)
    }
}

// MARK: - 教师加好友弹窗
@MainActor private struct TeacherFriendsSheet: View {
    @ObservedObject var board: BoardControl
    let room: Connection
    let onChanged: () -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var candidates: [TeacherFriendCandidate] = []
    @State private var loading = true
    @State private var busyID: String?
    @State private var error = ""

    private func reload() async {
        do {
            candidates = try await board.dmCandidates(for: room)
            error = ""
        } catch {
            self.error = (error as? BoardError)?.message ?? boardString("无法读取教师列表，请更新学校服务器。")
        }
        loading = false
    }

    private func act(_ action: String, peerID: String) {
        guard busyID == nil else { return }
        busyID = peerID
        Task {
            defer { busyID = nil }
            do {
                _ = try await board.dmFriendAction(for: room, action: action, peerID: peerID)
                await reload()
                onChanged()
            } catch {
                self.error = (error as? BoardError)?.message ?? boardString("操作失败，请重试。")
            }
        }
    }

    var body: some View {
        NavigationStack {
            List {
                if loading {
                    ProgressView(boardString("正在读取教师列表…"))
                } else if candidates.isEmpty {
                    Text(boardString("暂无其他教师账号")).foregroundStyle(.secondary)
                } else {
                    ForEach(candidates) { c in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(c.name).font(.headline)
                                Text(c.id).font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            switch c.relation {
                            case "friend":
                                Menu {
                                    Button(role: .destructive) { act("friendremove", peerID: c.id) } label: {
                                        Label(boardString("删除好友"), systemImage: "person.badge.minus")
                                    }
                                } label: {
                                    Text(boardString("已是好友")).font(.caption).foregroundStyle(.secondary)
                                }
                            case "incoming":
                                HStack(spacing: 8) {
                                    Button(boardString("同意")) { act("friendaccept", peerID: c.id) }
                                        .buttonStyle(.borderedProminent).controlSize(.small)
                                    Button(boardString("拒绝"), role: .destructive) { act("friendremove", peerID: c.id) }
                                        .buttonStyle(.bordered).controlSize(.small)
                                }
                            case "outgoing":
                                Text(boardString("等待对方确认")).font(.caption).foregroundStyle(.secondary)
                            default:
                                Button(boardString("加好友")) { act("friendadd", peerID: c.id) }
                                    .buttonStyle(.bordered).controlSize(.small)
                                    .disabled(busyID != nil)
                            }
                        }
                    }
                }
                if !error.isEmpty {
                    Text(error).font(.footnote).foregroundStyle(.red)
                }
            }
            .navigationTitle(boardString("添加教师好友"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button(boardString("完成")) { dismiss() } } }
            .task { await reload() }
            .refreshable { await reload() }
        }
    }
}

// MARK: - 教师之间私聊对话页与弹窗
@MainActor private struct TeacherDMImageSheet: View {
    @ObservedObject var board: BoardControl
    let room: Connection
    let media: ChatMediaRef
    @Environment(\.dismiss) private var dismiss
    @State private var image: UIImage?
    @State private var failed = false

    var body: some View {
        NavigationStack {
            Group {
                if let image {
                    Image(uiImage: image).resizable().scaledToFit().padding()
                } else if failed {
                    Label(boardString("图片加载失败"), systemImage: "exclamationmark.triangle").foregroundStyle(.secondary)
                } else {
                    ProgressView(boardString("正在加载图片…"))
                }
            }
            .navigationTitle(media.filename)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button(boardString("关闭")) { dismiss() } } }
        }
        .task {
            do {
                let data = try await board.dmDownloadMedia(for: room, mediaID: media.id)
                if let img = UIImage(data: data) { image = img } else { failed = true }
            } catch { failed = true }
        }
    }
}

@MainActor private struct TeacherDMConversationView: View {
    @ObservedObject var board: BoardControl
    let room: Connection
    let peerID: String
    let peerName: String
    let onChanged: () -> Void

    @Environment(\.boardFamily) private var family
    @Environment(\.colorScheme) private var scheme
    @Environment(\.scenePhase) private var phase
    @FocusState private var editing: Bool
    @StateObject private var dictation = TeacherDictation()
    @StateObject private var voice = ChatVoiceController()

    @State private var messages: [TeacherDMMessage] = []
    @State private var loading = true
    @State private var draft = ""
    @State private var quoted: TeacherDMMessage?
    @State private var sending = false
    @State private var uploadNote = ""
    @State private var status = ""
    @State private var statusTone = BoardNoticeTone.progress
    @State private var selectingMessage: SelectableMessageItem?
    @State private var previewMedia: ChatMediaRef?
    @State private var recallingMsg: TeacherDMMessage?
    @State private var deletingMsg: TeacherDMMessage?
    @State private var confirmClear = false
    @State private var pickedPhoto: PhotosPickerItem?
    @State private var pickingFile = false
    @State private var downloadingFileID: String?
    @State private var sharedFile: ChatFileShareItem?
    @State private var cleanupFileDir: URL?
    @State private var reviewItem: PendingDMMedia?
    @State private var reviewCleanupPending: URL?
    @State private var reviewError = ""

    private struct PendingDMMedia: Identifiable {
        let kind: String
        let filename: String
        let duration: Int
        let fileSize: Int64
        let url: URL
        let cleanup: URL?
        var id: URL { url }
        var sizeLabel: String {
            if fileSize >= 1_048_576 { return String(format: "%.1f MB", Double(fileSize) / 1_048_576.0) }
            if fileSize >= 1024 { return String(format: "%.1f KB", Double(fileSize) / 1024.0) }
            return "\(max(0, fileSize)) B"
        }
    }

    private func prepareDMReview(kind: String, filename: String, duration: Int, url: URL, cleanup: URL?) {
        let size = ((try? FileManager.default.attributesOfItem(atPath: url.path)[.size] as? NSNumber)?.int64Value) ?? 0
        guard size > 0, reviewItem == nil, !sending else {
            if let cleanup { try? FileManager.default.removeItem(at: cleanup) }
            return
        }
        voice.stopPlayback()
        reviewError = ""
        reviewCleanupPending = cleanup
        reviewItem = PendingDMMedia(kind: kind, filename: filename, duration: duration, fileSize: size, url: url, cleanup: cleanup)
    }

    private var ordered: [TeacherDMMessage] { messages.reversed() }

    private func markSeenAndRead() async {
        guard phase == .active, !Task.isCancelled, let latestIn = messages.first(where: { !$0.outgoing })?.id else { return }
        let key = TeacherDMPeer.cursorKey(origin: room.serverOrigin, token: room.token, peerID: peerID)
        let defaults = UserDefaults.standard
        let seenKey = key + ".seen"
        let curSeen = defaults.string(forKey: seenKey).flatMap { Int64($0) } ?? 0
        if latestIn > curSeen { defaults.set(String(latestIn), forKey: seenKey) }
        let curAlert = defaults.string(forKey: key).flatMap { Int64($0) } ?? 0
        if latestIn > curAlert { defaults.set(String(latestIn), forKey: key) }
        if latestIn > (defaults.string(forKey: key + ".ack").flatMap { Int64($0) } ?? 0) {
            do {
                try await board.dmMarkRead(for: room, peerID: peerID, upTo: latestIn)
                defaults.set(String(latestIn), forKey: key + ".ack")
            } catch { /* 仍在前台时下一轮重试。 */ }
        }
        if latestIn > curSeen, !Task.isCancelled { onChanged() }
    }

    private func loadHistory() async {
        do {
            let list = try await board.dmHistory(for: room, peerID: peerID)
            guard !Task.isCancelled else { return }
            loading = false
            if messages != list {
                messages = list
                InboxLocalCache.saveDM(for: room, peerID: peerID, messages: list)
            }
            await markSeenAndRead()
        } catch {
            if !Task.isCancelled {
                loading = false
                statusTone = .error
                status = (error as? BoardError)?.message ?? boardString("无法读取教师对话。")
            }
        }
    }

    private func sendText() {
        let body = InboxReplyAttempt.body(draft)
        guard !body.isEmpty, body.utf16.count <= 1000, !sending, !dictation.listening else { return }
        let q = quoted?.id ?? 0
        let nonce = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        sending = true
        let originalDraft = draft
        draft = ""
        Task {
            defer { sending = false }
            do {
                _ = try await board.dmSend(for: room, peerID: peerID, quoteSeq: q, nonce: nonce, text: body)
                quoted = nil
                status = ""
                await loadHistory()
            } catch {
                draft = originalDraft
                statusTone = .error
                status = (error as? BoardError)?.message ?? boardString("发送失败，请重试。")
            }
        }
    }

    private func sendMedia(kind: String, filename: String, duration: Int, fileURL: URL, cleanup: URL?) {
        guard !sending else { if let cleanup { try? FileManager.default.removeItem(at: cleanup) }; return }
        let size = (try? FileManager.default.attributesOfItem(atPath: fileURL.path)[.size] as? Int) ?? 0
        guard size > 0 else { if let cleanup { try? FileManager.default.removeItem(at: cleanup) }; return }
        let q = quoted?.id ?? 0
        let cap = draft
        sending = true
        uploadNote = boardString("正在上传 0%…")
        Task {
            defer {
                sending = false
                uploadNote = ""
                if let cleanup { try? FileManager.default.removeItem(at: cleanup) }
            }
            do {
                try await board.dmUploadMedia(for: room, peerID: peerID, quoteSeq: q, kind: kind, filename: filename,
                                              duration: duration, fileURL: fileURL, fileSize: size, caption: cap) { pct in
                    uploadNote = boardString("正在上传 %d%%…", pct)
                }
                draft = ""
                quoted = nil
                status = ""
                await loadHistory()
            } catch {
                statusTone = .error
                status = (error as? BoardError)?.message ?? boardString("附件发送失败。")
            }
        }
    }

    private func downloadAndShareFile(_ media: ChatMediaRef) {
        guard downloadingFileID == nil else { return }
        downloadingFileID = media.id
        Task {
            defer { downloadingFileID = nil }
            do {
                let data = try await board.dmDownloadMedia(for: room, mediaID: media.id)
                let dir = FileManager.default.temporaryDirectory.appendingPathComponent("cb-dm-\(UUID().uuidString)", isDirectory: true)
                try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                let dest = dir.appendingPathComponent(media.filename)
                try data.write(to: dest)
                if let old = cleanupFileDir { try? FileManager.default.removeItem(at: old) }
                cleanupFileDir = dir
                sharedFile = ChatFileShareItem(url: dest, cleanupDir: dir)
            } catch {
                statusTone = .error
                status = (error as? BoardError)?.message ?? boardString("文件下载失败。")
            }
        }
    }

    @AppStorage("appearance.chatFont") private var chatFontSize: Double = 18
    @State private var showDMPlus = false
    @State private var lastAnchoredDM: Int64?
    @State private var keyboardLift: CGFloat = 0

    private static func keyboardOverlap(from note: Notification) -> (height: CGFloat, duration: Double) {
        let duration = (note.userInfo?[UIResponder.keyboardAnimationDurationUserInfoKey] as? Double) ?? 0.25
        guard let end = note.userInfo?[UIResponder.keyboardFrameEndUserInfoKey] as? CGRect else {
            return (0, duration)
        }
        let scene = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first
        let win = scene?.windows.first { $0.isKeyWindow } ?? scene?.windows.first
        let screenH = win?.bounds.height ?? UIScreen.main.bounds.height
        let safeBottom = win?.safeAreaInsets.bottom ?? 0
        let raw = max(0, screenH - end.minY)
        return (raw > 20 ? max(0, raw - safeBottom) : 0, duration)
    }

    var body: some View {
        VStack(spacing: 0) {
            ScrollViewReader { proxy in
                ScrollView {
                    VStack(alignment: .leading, spacing: 8) {
                        if loading { ProgressView(boardString("正在读取…")).frame(maxWidth: .infinity).padding() }
                        else if ordered.isEmpty {
                            Text(boardString("暂无对话记录，可以直接发送消息、图片、语音或文件。")).font(.footnote).foregroundStyle(.secondary)
                                .frame(maxWidth: .infinity, alignment: .center).padding(.vertical, 24)
                        }
                        ForEach(ordered) { msg in
                            dmRow(msg)
                        }
                        Color.clear.frame(height: 1).id("dm-bottom")
                    }
                    .padding(.horizontal, 16).padding(.vertical, 12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .contentShape(Rectangle())
                    .onTapGesture { editing = false }
                }
                .boardBottomAnchoredScroll()
                .scrollDismissesKeyboard(.interactively)
                .onChange(of: ordered.last?.id) { latest in
                    guard let latest else { return }
                    let previous = lastAnchoredDM
                    lastAnchoredDM = latest
                    if #available(iOS 17.0, *) {
                        guard previous != nil && previous != latest else { return }
                        withAnimation(.easeOut(duration: 0.18)) { proxy.scrollTo("dm-bottom", anchor: .bottom) }
                    } else {
                        guard previous != latest else { return }
                        if previous == nil {
                            proxy.scrollTo("dm-bottom", anchor: .bottom)
                        } else {
                            withAnimation(.easeOut(duration: 0.18)) { proxy.scrollTo("dm-bottom", anchor: .bottom) }
                        }
                    }
                }
                .onReceive(NotificationCenter.default.publisher(for: UIResponder.keyboardWillChangeFrameNotification)) { note in
                    let kb = Self.keyboardOverlap(from: note)
                    guard abs(keyboardLift - kb.height) >= 0.5 else { return }
                    withAnimation(.easeOut(duration: max(0.18, kb.duration))) {
                        keyboardLift = kb.height
                        if kb.height > 0 {
                            proxy.scrollTo("dm-bottom", anchor: .bottom)
                        }
                    }
                }
                .onReceive(NotificationCenter.default.publisher(for: UIResponder.keyboardWillHideNotification)) { note in
                    guard keyboardLift >= 0.5 else { return }
                    let duration = (note.userInfo?[UIResponder.keyboardAnimationDurationUserInfoKey] as? Double) ?? 0.25
                    withAnimation(.easeOut(duration: max(0.18, duration))) {
                        keyboardLift = 0
                    }
                }
            }
            Divider()
            composerBar
        }
        .padding(.bottom, keyboardLift)
        .ignoresSafeArea(.keyboard, edges: .bottom)
        .background((scheme == .dark ? Color(red: 14/255, green: 22/255, blue: 33/255) : Color(red: 230/255, green: 238/255, blue: 244/255)).ignoresSafeArea())
        .navigationTitle(peerName)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Menu {
                    Button(role: .destructive) { confirmClear = true } label: {
                        Label(boardString("清空聊天记录"), systemImage: "trash")
                    }
                } label: { Image(systemName: "ellipsis.circle") }
            }
        }
        .task {
            let cached = await InboxLocalCache.loadDM(for: room, peerID: peerID)
            guard !Task.isCancelled else { return }
            if !cached.isEmpty {
                messages = cached
                loading = false
            }
            await loadHistory()
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 3_000_000_000)
                guard !Task.isCancelled else { return }
                await loadHistory()
            }
        }
        .onDisappear {
            dictation.cancel()
            voice.stopPlayback()
            voice.cancelRecording()
            if let c = reviewCleanupPending ?? reviewItem?.cleanup { try? FileManager.default.removeItem(at: c) }
            reviewCleanupPending = nil
            reviewItem = nil
            if let old = cleanupFileDir { try? FileManager.default.removeItem(at: old); cleanupFileDir = nil }
        }
        .onChange(of: phase) { if $0 == .background { dictation.cancel(); voice.stopPlayback(); voice.cancelRecording() } }
        .onChange(of: pickedPhoto) { item in
            guard let item else { return }
            pickedPhoto = nil
            Task {
                guard let data = try? await item.loadTransferable(type: Data.self), !data.isEmpty else { return }
                let dir = FileManager.default.temporaryDirectory.appendingPathComponent("cb-dm-img-\(UUID().uuidString)", isDirectory: true)
                try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                let jpgData = UIImage(data: data)?.jpegData(compressionQuality: 0.85) ?? data
                let url = dir.appendingPathComponent("photo.jpg")
                try? jpgData.write(to: url)
                prepareDMReview(kind: "image", filename: "photo.jpg", duration: 0, url: url, cleanup: dir)
            }
        }
        .fileImporter(isPresented: $pickingFile, allowedContentTypes: [.item]) { result in
            guard case .success(let url) = result else { return }
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            let dir = FileManager.default.temporaryDirectory.appendingPathComponent("cb-dm-file-\(UUID().uuidString)", isDirectory: true)
            try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            let name = url.lastPathComponent.isEmpty ? "file.bin" : url.lastPathComponent
            let dst = dir.appendingPathComponent(name)
            if (try? FileManager.default.copyItem(at: url, to: dst)) != nil {
                prepareDMReview(kind: "file", filename: name, duration: 0, url: dst, cleanup: dir)
            } else {
                try? FileManager.default.removeItem(at: dir)
            }
        }
        .sheet(item: $reviewItem, onDismiss: {
            voice.stopPlayback()
            if let c = reviewCleanupPending {
                try? FileManager.default.removeItem(at: c)
                reviewCleanupPending = nil
            }
            reviewError = ""
        }) { item in
            VStack(spacing: 18) {
                Text(peerName).font(.headline)
                if item.kind == "voice" {
                    let playing = voice.playingID == item.url.absoluteString
                    Button {
                        if playing { voice.stopPlayback() }
                        else {
                            do { reviewError = ""; try voice.preview(item.url) }
                            catch { reviewError = boardString("无法播放该语音。") }
                        }
                    } label: {
                        Label(boardString(playing ? "停止试听" : "试听") + " · \(item.duration)s", systemImage: playing ? "stop.fill" : "play.fill")
                    }.buttonStyle(BoardPressStyle(.bordered))
                } else {
                    if item.kind == "image", let photo = UIImage(contentsOfFile: item.url.path) {
                        Image(uiImage: photo).resizable().scaledToFit().frame(maxHeight: 260)
                    }
                    Text("\(item.filename) · \(item.sizeLabel)").lineLimit(3)
                }
                if !reviewError.isEmpty { Text(reviewError).font(.footnote).foregroundStyle(.red) }
                HStack(spacing: 16) {
                    Button(boardString("取消")) {
                        voice.stopPlayback()
                        if let c = reviewCleanupPending ?? item.cleanup { try? FileManager.default.removeItem(at: c) }
                        reviewCleanupPending = nil
                        reviewError = ""
                        reviewItem = nil
                    }.buttonStyle(BoardPressStyle(.bordered))
                    Button(boardString("确认发送")) {
                        voice.stopPlayback()
                        reviewCleanupPending = nil
                        reviewError = ""
                        reviewItem = nil
                        sendMedia(kind: item.kind, filename: item.filename, duration: item.duration, fileURL: item.url, cleanup: item.cleanup)
                    }.buttonStyle(BoardPressStyle(.prominent)).tint(family.action)
                }
            }
            .padding(24)
            .presentationDetents([.medium])
        }
        .sheet(item: $selectingMessage) { item in SelectableMessageSheet(text: item.text) }
        .sheet(item: $previewMedia) { media in TeacherDMImageSheet(board: board, room: room, media: media) }
        .sheet(item: $sharedFile) { item in ChatFileShareSheet(url: item.url) }
        .alert(boardString("撤回这条消息？"), isPresented: Binding(get: { recallingMsg != nil }, set: { if !$0 { recallingMsg = nil } }), presenting: recallingMsg) { msg in
            Button(boardString("撤回"), role: .destructive) {
                Task {
                    do { try await board.dmRecall(for: room, seq: msg.id); await loadHistory() }
                    catch { statusTone = .error; status = (error as? BoardError)?.message ?? boardString("撤回失败。") }
                }
            }
            Button(boardString("取消"), role: .cancel) {}
        } message: { _ in Text(boardString("发出 3 分钟内的消息可撤回。")) }
        .alert(boardString("删除这条消息？"), isPresented: Binding(get: { deletingMsg != nil }, set: { if !$0 { deletingMsg = nil } }), presenting: deletingMsg) { msg in
            Button(boardString("删除"), role: .destructive) {
                Task {
                    do { try await board.dmDelete(for: room, seq: msg.id); await loadHistory() }
                    catch { statusTone = .error; status = boardString("删除失败。") }
                }
            }
            Button(boardString("取消"), role: .cancel) {}
        } message: { _ in Text(boardString("仅从本机和当前账号记录中隐藏。")) }
        .alert(boardString("清空与 %@ 的聊天记录？", peerName), isPresented: $confirmClear) {
            Button(boardString("清空"), role: .destructive) {
                let maxSeq = messages.map(\.id).max() ?? 0
                guard maxSeq > 0 else { return }
                Task {
                    do { try await board.dmClear(for: room, peerID: peerID, upTo: maxSeq); await loadHistory() }
                    catch { statusTone = .error; status = boardString("清空失败。") }
                }
            }
            Button(boardString("取消"), role: .cancel) {}
        }
    }

    @ViewBuilder private func dmRow(_ msg: TeacherDMMessage) -> some View {
        HStack(alignment: .top, spacing: 8) {
            if msg.outgoing {
                Spacer(minLength: 28)
            } else {
                AvatarView(origin: room.serverOrigin, target: AvatarCache.userTarget(peerID), size: 34)
                    .padding(.top, 14)
            }
            VStack(alignment: msg.outgoing ? .trailing : .leading, spacing: 3) {
                Text(msg.date.formatted(date: .omitted, time: .shortened)).font(.caption2).foregroundStyle(.secondary)
                VStack(alignment: .leading, spacing: 5) {
                    if msg.quoteSeq > 0, let q = messages.first(where: { $0.id == msg.quoteSeq }) {
                        Text(boardString("引用：%@", q.text))
                            .font(.caption).lineLimit(2).foregroundStyle(.secondary)
                            .padding(.horizontal, 8).padding(.vertical, 3)
                            .background(Color.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 6))
                    }
                    if let media = msg.media {
                        if media.isImage {
                            Button { previewMedia = media } label: {
                                Label(boardString("查看图片 (%@)", media.sizeLabel), systemImage: "photo")
                                    .font(.subheadline.weight(.medium))
                            }
                        } else if media.isVoice {
                            Button {
                                voice.toggleDMPlayback(media: media, room: room, board: board) { err in statusTone = .error; status = err }
                            } label: {
                                HStack(spacing: 6) {
                                    Image(systemName: voice.playingID == media.id ? "stop.circle.fill" : "play.circle.fill")
                                    Text(voice.loadingID == media.id ? boardString("加载中…") : boardString("语音 %d秒", media.duration))
                                }.font(.subheadline.weight(.medium))
                            }
                        } else {
                            Button { downloadAndShareFile(media) } label: {
                                Label(downloadingFileID == media.id ? boardString("正在下载…") : "\(media.filename) (\(media.sizeLabel))", systemImage: "doc")
                                    .font(.subheadline)
                            }
                        }
                    }
                    if !msg.text.isEmpty {
                        Text(msg.text).font(.system(size: chatFontSize)).fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(.horizontal, 14).padding(.vertical, 8)
                .background(msg.outgoing
                            ? (scheme == .dark ? Color(red: 43/255, green: 82/255, blue: 120/255) : Color(red: 239/255, green: 253/255, blue: 222/255))
                            : (scheme == .dark ? Color(red: 24/255, green: 37/255, blue: 51/255) : Color.white),
                            in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                .contextMenu {
                    Button { quoted = msg } label: { Label(boardString("引用"), systemImage: "quote.bubble") }
                    if !msg.text.isEmpty {
                        Button { UIPasteboard.general.string = msg.text; statusTone = .success; status = boardString("已复制") } label: {
                            Label(boardString("复制"), systemImage: "doc.on.doc")
                        }
                        Button { selectingMessage = SelectableMessageItem(text: msg.text) } label: {
                            Label(boardString("选择文字"), systemImage: "selection.pin.in.out")
                        }
                    }
                    if msg.outgoing && Date().timeIntervalSince(msg.date) <= 180 {
                        Button(role: .destructive) { recallingMsg = msg } label: {
                            Label(boardString("撤回"), systemImage: "arrow.uturn.backward")
                        }
                    }
                    Button(role: .destructive) { deletingMsg = msg } label: {
                        Label(boardString("删除"), systemImage: "trash")
                    }
                }
                if msg.outgoing {
                    Text(msg.readAt > 0 ? boardString("已读") : boardString("已发送")).font(.caption2).foregroundStyle(.secondary)
                }
            }
            if msg.outgoing {
                AvatarView(origin: room.serverOrigin, target: AvatarCache.userTarget(board.signedInUser), size: 34)
                    .padding(.top, 14)
            } else {
                Spacer(minLength: 28)
            }
        }.id(msg.id)
    }

    private var composerBar: some View {
        VStack(alignment: .leading, spacing: 6) {
            if let q = quoted {
                HStack {
                    Text(boardString("引用：%@", q.text)).font(.caption).lineLimit(1).foregroundStyle(.secondary)
                    Spacer()
                    Button { quoted = nil } label: { Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary) }
                }
            }
            if !uploadNote.isEmpty { Text(uploadNote).font(.caption).foregroundStyle(.secondary) }
            if !status.isEmpty { Text(status).font(.caption).foregroundStyle(statusTone == .error ? .red : .secondary) }
            if !dictation.status.isEmpty { Text(dictation.status).font(.caption).foregroundStyle(.secondary) }
            if voice.recording {
                HStack(spacing: 12) {
                    Button {
                        if let res = voice.finishRecording(onError: { statusTone = .error; status = $0 }) {
                            prepareDMReview(kind: "voice", filename: "voice.wav", duration: res.1, url: res.0, cleanup: res.0)
                        }
                    } label: {
                        Label(boardString("结束录音 %d秒", voice.elapsed), systemImage: "stop.circle.fill")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(Color.white)
                            .padding(.horizontal, 12).padding(.vertical, 6)
                            .background(Color.red, in: Capsule())
                    }.buttonStyle(.plain)
                    Button(boardString("取消")) { voice.cancelRecording() }
                        .font(.subheadline).foregroundStyle(.secondary).buttonStyle(.plain)
                    Spacer(minLength: 0)
                }
            } else {
                if showDMPlus {
                    HStack(spacing: 8) {
                        PhotosPicker(selection: $pickedPhoto, matching: .images) {
                            HStack(spacing: 5) {
                                Image(systemName: "photo.on.rectangle")
                                Text(boardString("发图片"))
                            }
                            .font(.subheadline.weight(.medium)).foregroundStyle(.tint)
                            .frame(maxWidth: .infinity, minHeight: 34)
                            .background(BoardPalette.surface, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                        }
                        .buttonStyle(.plain)
                        .disabled(sending || dictation.listening)
                        Button {
                            showDMPlus = false
                            editing = false; status = ""
                            voice.startRecording(onAutoFinish: { url, sec in
                                prepareDMReview(kind: "voice", filename: "voice.wav", duration: sec, url: url, cleanup: url)
                            }, onError: { statusTone = .error; status = $0 })
                        } label: {
                            HStack(spacing: 5) {
                                Image(systemName: "waveform")
                                Text(boardString("发语音"))
                            }
                            .font(.subheadline.weight(.medium)).foregroundStyle(.tint)
                            .frame(maxWidth: .infinity, minHeight: 34)
                            .background(BoardPalette.surface, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                        }
                        .buttonStyle(.plain)
                        .disabled(sending || dictation.listening)
                        Button {
                            showDMPlus = false
                            editing = false; pickingFile = true
                        } label: {
                            HStack(spacing: 5) {
                                Image(systemName: "paperclip")
                                Text(boardString("发文件"))
                            }
                            .font(.subheadline.weight(.medium)).foregroundStyle(.tint)
                            .frame(maxWidth: .infinity, minHeight: 34)
                            .background(BoardPalette.surface, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                        }
                        .buttonStyle(.plain)
                        .disabled(sending || dictation.listening)
                    }
                    .padding(.vertical, 2)
                }
                HStack(alignment: .bottom, spacing: 6) {
                    Button {
                        withAnimation(.easeOut(duration: 0.16)) { showDMPlus.toggle() }
                    } label: {
                        Image(systemName: showDMPlus ? "xmark.circle.fill" : "plus.circle.fill")
                            .font(.title3.weight(.medium))
                            .foregroundStyle(Color.accentColor)
                            .frame(width: 32, height: 34)
                    }
                    .buttonStyle(.plain)
                    .disabled(sending || dictation.listening)
                    Button {
                        editing = false
                        dictation.toggle { draft = TeacherDictation.appended($0, to: draft, limit: 1000) }
                    } label: {
                        Image(systemName: dictation.listening ? "mic.fill" : "mic").foregroundStyle(dictation.listening ? .red : .accentColor)
                            .frame(width: 28, height: 34)
                    }
                    .buttonStyle(.plain)
                    .disabled(sending)
                    TextField(boardString("发消息给 %@", peerName), text: $draft, axis: .vertical)
                        .font(.system(size: chatFontSize))
                        .lineLimit(1...4)
                        .padding(.horizontal, 12).padding(.vertical, 10)
                        .background(BoardPalette.surface, in: RoundedRectangle(cornerRadius: 11, style: .continuous))
                        .focused($editing).disabled(sending)
                    Button {
                        sendText()
                    } label: {
                        Image(systemName: "paperplane.fill")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(Color.white)
                            .frame(width: 36, height: 34)
                            .background(family.action.opacity((sending || dictation.listening || draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty) ? 0.42 : 1),
                                        in: RoundedRectangle(cornerRadius: 11, style: .continuous))
                    }
                    .buttonStyle(.plain)
                    .disabled(sending || dictation.listening || draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
        .padding(.horizontal, 12).padding(.top, 6).padding(.bottom, 10)
        .background { BoardActionBar() }
    }
}

// 消息中心本地持久化缓存：按服务器与账号隔离保存班级对象、教师好友及聊天历史，先核验授权，再按摘要复用记录。
private enum InboxLocalCache {
    struct CachedMedia: Codable {
        let id, kind, filename: String
        let size: Int64
        let duration: Int
        init(_ m: ChatMediaRef) { id = m.id; kind = m.kind; filename = m.filename; size = m.size; duration = m.duration }
        func toRef() -> ChatMediaRef { ChatMediaRef(id: id, kind: kind, size: size, duration: duration, filename: filename) }
    }
    struct CachedEntry: Codable {
        let id: Int64
        let time: Double
        let text: String
        let hasImage: Bool
        let media: CachedMedia?
        let broadcast: Bool?
    }
    struct CachedReply: Codable {
        let id: Int64
        let sourceID: String
        let time: Double
        let fullScreen: Bool
        let readAt: Int64?
        let text: String
        let media: CachedMedia?
        let mine: Bool
    }
    struct CachedClassroom: Codable {
        let base: String
        let name: String?
        let alias: String?
        let stamp: String
        let entries: [CachedEntry]
        let replies: [CachedReply]
    }
    struct CachedPeer: Codable {
        let id, name, preview, stamp: String
        let latestSeq, latestInSeq: Int64
        let latestTime: Double?
    }
    struct CachedDM: Codable {
        let id, quoteSeq: Int64
        let time: Double
        let outgoing: Bool
        let readAt: Int64
        let text: String
        let media: CachedMedia?
    }
    struct Snapshot: Codable {
        var classrooms: [CachedClassroom] = []
        var dmPeers: [CachedPeer] = []
        var dmHistories: [String: [CachedDM]] = [:]
    }

    // 快照写入、退出清理、手动清理共用串行队列，避免整份 JSON 的并发更新互相覆盖。
    static let io = DispatchQueue(label: "classboard.inbox.storage", qos: .utility)
    struct Part: Identifiable {
        let id: String
        let title: String
        let bytes: Int64
        var files: [URL] = []
        var roomID: String? = nil
    }

    private static func groups() -> [String: [URL]] {
        let fm = FileManager.default
        var result: [String: [URL]] = [:]
        for dir in fm.urls(for: .cachesDirectory, in: .userDomainMask) + [fm.temporaryDirectory] {
            let files = (try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: [.contentModificationDateKey, .isRegularFileKey])) ?? []
            for url in files {
                guard let info = try? url.resourceValues(forKeys: [.isRegularFileKey, .contentModificationDateKey, .isSymbolicLinkKey]),
                      info.isSymbolicLink != true else { continue }
                let name = url.lastPathComponent
                if name == "ClassBoardAvatars" && dir != fm.temporaryDirectory {
                    // 只扫描头像专用目录，索引与图片一起计入总量，不跨符号链接。
                    let schools = (try? fm.contentsOfDirectory(at: url, includingPropertiesForKeys: nil)) ?? []
                    for school in schools {
                        guard let attrs = try? school.resourceValues(forKeys: [.isDirectoryKey,.isSymbolicLinkKey]),
                              attrs.isDirectory == true, attrs.isSymbolicLink != true else { continue }
                        let items = (try? fm.contentsOfDirectory(at: school, includingPropertiesForKeys: nil)) ?? []
                        for file in items where file.pathExtension == "img" || file.lastPathComponent == "index.json" {
                            if (try? file.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true {
                                result["头像缓存", default: []].append(file)
                            }
                        }
                    }
                } else if dir == fm.temporaryDirectory {
                    guard let date = info.contentModificationDate, date.timeIntervalSinceNow < -86400,
                          name.range(of: #"^cb-(voice|photo|file|dl|dm|dm-img|dm-file)-[A-Fa-f0-9-]{36}(\.[^/]+)?$"#, options: .regularExpression) != nil else { continue }
                    let type = name.hasPrefix("cb-voice-") ? "语音临时文件" :
                        (name.hasPrefix("cb-photo-") || name.hasPrefix("cb-dm-img-") ? "图片临时文件" : "文件临时副本")
                    result[type, default: []].append(url)
                } else if info.isRegularFile == true && name.range(of: #"^classboard-inbox-v2-[a-f0-9]{24}\.json$"#, options: .regularExpression) != nil {
                    result["chat", default: []].append(url)
                }
            }
        }
        return result
    }

    private static func size(_ url: URL) -> Int64 {
        guard let info = try? url.resourceValues(forKeys: [.fileSizeKey, .isDirectoryKey, .isSymbolicLinkKey]), info.isSymbolicLink != true else { return 0 }
        if info.isDirectory == true {
            let items = (try? FileManager.default.contentsOfDirectory(at: url, includingPropertiesForKeys: nil)) ?? []
            return items.reduce(Int64(0)) { $0 + size($1) }
        }
        return Int64(info.fileSize ?? 0)
    }

    private static func removeCacheItem(_ url: URL) throws {
        if url.deletingLastPathComponent().deletingLastPathComponent().lastPathComponent == "ClassBoardAvatars" {
            try AvatarDisk.shared.remove(url)
        } else {
            try FileManager.default.removeItem(at: url)
        }
    }

    static func trim() {
        let prefs = UserDefaults.standard
        let days = prefs.object(forKey: "storage.days") as? Int ?? 30
        let cap = Int64(prefs.object(forKey: "storage.mb") as? Int ?? 512) * 1048576
        let items = groups().values.flatMap { $0 }.map { url in
            (url, (try? url.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? Date(), size(url))
        }.sorted { $0.1 < $1.1 }
        var total = items.reduce(Int64(0)) { $0 + $1.2 }
        for (url, date, bytes) in items where (days > 0 && date.timeIntervalSinceNow < -Double(days)*86400) || (cap > 0 && total > cap) {
            do { try removeCacheItem(url); total -= bytes } catch { continue }
        }
    }

    static func manage(_ room: Connection?, removing part: Part?) throws -> [Part] {
        let fm = FileManager.default
        if let part {
            if let key = part.roomID, let room, let url = fileURL(for: room) {
                var snap = try JSONDecoder().decode(Snapshot.self, from: Data(contentsOf: url))
                if key.isEmpty { snap.dmPeers = []; snap.dmHistories = [:] }
                else { snap.classrooms.removeAll { $0.base == key } }
                try JSONEncoder().encode(snap).write(to: url, options: .atomic)
            }
            for url in part.files where fm.fileExists(atPath: url.path) { try removeCacheItem(url) }
        }
        trim()
        let grouped = groups()
        var parts: [Part] = []
        func add(_ label: String, _ urls: [URL]) {
            parts.append(Part(id: label, title: boardString(label), bytes: urls.reduce(0) { $0 + size($1) }, files: urls))
        }
        add("全部可清理缓存（所有账号）", grouped.values.flatMap { $0 })
        for key in grouped.keys.sorted() where key != "chat" { add(key, grouped[key] ?? []) }
        // 无法判定旧共享副本所属账号，单独确认，永不纳入自动回收。
        if let legacy = fm.urls(for: .documentDirectory, in: .userDomainMask).first?.appendingPathComponent("SentArchive"),
           fm.fileExists(atPath: legacy.path) { add("旧版共享发送副本（所有账号）", [legacy]) }
        if let room {
            let snap = readSnapshot(for: room)
            let encoder = JSONEncoder()
            for c in snap.classrooms {
                let title = [c.alias,c.name].compactMap { $0 }.first { !$0.isEmpty } ?? c.base
                parts.append(Part(id: c.base, title: title, bytes: Int64(try encoder.encode(c).count), roomID: c.base))
            }
            if !snap.dmPeers.isEmpty || !snap.dmHistories.isEmpty {
                let count = try encoder.encode(snap.dmPeers).count + encoder.encode(snap.dmHistories).count
                parts.append(Part(id: "dm", title: boardString("教师私聊"), bytes: Int64(count), roomID: ""))
            }
        }
        return parts
    }

    private static func fileURL(for room: Connection) -> URL? {
        guard let dir = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first else { return nil }
        let raw = (room.serverOrigin?.absoluteString ?? "") + "|" + room.token
        let digest = SHA256.hash(data: Data(raw.utf8)).prefix(12).map { String(format: "%02x", $0) }.joined()
        return dir.appendingPathComponent("classboard-inbox-v2-\(digest).json")
    }

    static func clear(for room: Connection) {
        io.async { if let url = fileURL(for: room) { try? FileManager.default.removeItem(at: url) } }
    }

    private static func readSnapshot(for room: Connection) -> Snapshot {
        guard let url = fileURL(for: room), let data = try? Data(contentsOf: url),
              let snap = try? JSONDecoder().decode(Snapshot.self, from: data) else { return Snapshot() }
        return snap
    }

    private static func writeSnapshot(_ snap: Snapshot, for room: Connection) {
        guard let url = fileURL(for: room), let data = try? JSONEncoder().encode(snap) else { return }
        if (try? Data(contentsOf: url)) == data { return }
        try? data.write(to: url, options: .atomic)
        trim()
    }

    // 读取也排在同一队列上，等待写入完成时不阻塞界面。
    private static func snapshot(for room: Connection) async -> Snapshot {
        await withCheckedContinuation { continuation in
            io.async { continuation.resume(returning: readSnapshot(for: room)) }
        }
    }

    static func load(for room: Connection) async -> (classrooms: [NativeInbox.ClassroomInbox], dmPeers: [TeacherDMPeer]) {
        let snap = await snapshot(for: room)
        let rooms: [NativeInbox.ClassroomInbox] = snap.classrooms.compactMap { c in
            guard let url = URL(string: c.base) else { return nil }
            let conn = Connection(base: url, pin: "", token: room.token, name: c.name, alias: c.alias)
            let entries = c.entries.map {
                InboxEntry(id: $0.id, source: conn, date: Date(timeIntervalSince1970: $0.time),
                           text: $0.text, hasImage: $0.hasImage, media: $0.media?.toRef(), broadcast: $0.broadcast ?? false)
            }
            let replies = c.replies.map {
                InboxReplyRecord(id: $0.id, sourceID: $0.sourceID, date: Date(timeIntervalSince1970: $0.time),
                                 fullScreen: $0.fullScreen, readAt: $0.readAt,
                                 text: $0.text, mine: $0.mine, media: $0.media?.toRef())
            }
            return NativeInbox.ClassroomInbox(source: conn, entries: entries, replies: replies, stamp: c.stamp)
        }
        let peers = snap.dmPeers.map {
            TeacherDMPeer(id: $0.id, name: $0.name, latestSeq: $0.latestSeq, latestInSeq: $0.latestInSeq,
                          latestDate: $0.latestTime.map { Date(timeIntervalSince1970: $0) },
                          latestPreview: $0.preview, stamp: $0.stamp)
        }
        return (rooms, peers)
    }

    static func save(for room: Connection, classrooms: [NativeInbox.ClassroomInbox], dmPeers: [TeacherDMPeer]) {
        let cachedRooms = classrooms.map { c in
            let entries = (c.entries ?? []).prefix(120).map {
                CachedEntry(id: $0.id, time: $0.date.timeIntervalSince1970, text: $0.text,
                            hasImage: $0.hasImage, media: $0.media.map { CachedMedia($0) }, broadcast: $0.broadcast)
            }
            let replies = (c.replies ?? []).prefix(150).map {
                CachedReply(id: $0.id, sourceID: $0.sourceID, time: $0.date.timeIntervalSince1970,
                            fullScreen: $0.fullScreen, readAt: $0.readAt,
                            text: $0.text, media: $0.media.map { CachedMedia($0) }, mine: $0.mine)
            }
            return CachedClassroom(base: c.source.base.absoluteString, name: c.source.name, alias: c.source.alias,
                                   stamp: c.stamp, entries: entries, replies: replies)
        }
        let peers = dmPeers.map {
            CachedPeer(id: $0.id, name: $0.name, preview: $0.latestPreview, stamp: $0.stamp,
                       latestSeq: $0.latestSeq, latestInSeq: $0.latestInSeq,
                       latestTime: $0.latestDate?.timeIntervalSince1970)
        }
        io.async {
            var snap = readSnapshot(for: room)
            snap.classrooms = cachedRooms
            snap.dmPeers = peers
            writeSnapshot(snap, for: room)
        }
    }

    static func loadDM(for room: Connection, peerID: String) async -> [TeacherDMMessage] {
        let snap = await snapshot(for: room)
        return (snap.dmHistories[peerID] ?? []).map {
            TeacherDMMessage(id: $0.id, date: Date(timeIntervalSince1970: $0.time), outgoing: $0.outgoing,
                             quoteSeq: $0.quoteSeq, readAt: $0.readAt, text: $0.text, media: $0.media?.toRef())
        }
    }

    static func saveDM(for room: Connection, peerID: String, messages: [TeacherDMMessage]) {
        let history = messages.prefix(150).map {
            CachedDM(id: $0.id, quoteSeq: $0.quoteSeq, time: $0.date.timeIntervalSince1970,
                     outgoing: $0.outgoing, readAt: $0.readAt, text: $0.text,
                     media: $0.media.map { CachedMedia($0) })
        }
        io.async {
            var snap = readSnapshot(for: room)
            snap.dmHistories[peerID] = history
            writeSnapshot(snap, for: room)
        }
    }
}

@MainActor private struct TeacherDMNotice: View {
    @AppStorage("appearance.family") private var boardFamily = BoardColorFamily.ocean
    @ObservedObject var board: BoardControl
    let source: Connection
    let peerID: String
    let peerName: String
    let messages: [TeacherDMMessage]
    let close: () -> Void
    @State private var draft = ""
    @State private var sending = false
    @State private var status = ""
    @State private var openFullInbox = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text(boardString("%@ · 新教师消息", peerName)).font(.headline)
                Spacer()
                Button(boardString("关闭")) { close() }
            }
            ScrollView {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(messages) { msg in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(msg.date.formatted(date: .omitted, time: .shortened)).font(.caption).foregroundStyle(.secondary)
                            Text(msg.text).font(.body)
                        }.padding(.vertical, 4)
                        Divider()
                    }
                }
            }
            HStack(spacing: 8) {
                TextField(boardString("快捷回复"), text: $draft).textFieldStyle(.roundedBorder).disabled(sending)
                Button(boardString("发送")) {
                    let body = InboxReplyAttempt.body(draft)
                    guard !body.isEmpty, !sending else { return }
                    sending = true
                    Task {
                        defer { sending = false }
                        do {
                            let nonce = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
                            _ = try await board.dmSend(for: source, peerID: peerID, quoteSeq: 0, nonce: nonce, text: body)
                            draft = ""
                            status = boardString("已发送")
                        } catch { status = boardString("发送失败") }
                    }
                }.buttonStyle(BoardPressStyle(.prominent)).tint(boardFamily.action)
                .disabled(sending || draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
            HStack {
                if !status.isEmpty { Text(status).font(.caption).foregroundStyle(.secondary) }
                Spacer()
                Button(boardString("打开对话")) { openFullInbox = true }
            }
        }
        .padding(20)
        .sheet(isPresented: $openFullInbox) {
            NativeInbox(board: board, initialRoom: source, noticeClose: { openFullInbox = false; close() }, initialDM: (peerID, peerName), directOnly: true)
        }
        .onAppear { board.inboxNoticeVisible = true }
        .onDisappear {
            board.inboxNoticeVisible = false
            // 弹窗关闭后同步推进教师私聊已读游标，避免消息中心重复显示红点。
            if let maxSeq = messages.map(\.id).max() {
                let seenKey = TeacherDMPeer.cursorKey(origin: source.serverOrigin, token: source.token, peerID: peerID) + ".seen"
                let defaults = UserDefaults.standard
                let cur = defaults.string(forKey: seenKey).flatMap { Int64($0) } ?? 0
                if maxSeq > cur { defaults.set(String(maxSeq), forKey: seenKey) }
            }
        }
    }
}

@MainActor final class TeacherDictation: ObservableObject {
    @Published private(set) var listening = false
    @Published private(set) var status = ""
    private static weak var active: TeacherDictation?
    private static var audioOwners = Set<UUID>()
    // 听写和播放可能先后占用同一个系统音频会话。释放时只移除调用方自己的持有标记。
    static func claimAudio(_ owner: UUID) {
        active?.cancel(boardString("已结束听写，麦克风或通话正在使用。"))
        audioOwners.insert(owner)
    }
    static func releaseAudio(_ owner: UUID) -> Bool { audioOwners.remove(owner) != nil }
    private var recognizer: SFSpeechRecognizer?
    private var engine: AVAudioEngine?
    private var request: SFSpeechAudioBufferRecognitionRequest?
    private var recognition: SFSpeechRecognitionTask?
    private var starting: Task<Void, Never>?
    private var timeout: Task<Void, Never>?
    private var previousAudio: (AVAudioSession.Category, AVAudioSession.Mode, AVAudioSession.CategoryOptions)?
    private var finish: ((String) -> Void)?
    private var transcript = ""
    private var attempt = UUID()

    func toggle(_ accept: @escaping (String) -> Void) {
        if listening { stopRecording(); return }
        guard Self.active == nil else { status = boardString("另一个输入框正在听写。"); return }
        Self.active = self
        attempt = UUID()
        let id = attempt
        listening = true
        status = boardString("正在准备听写…")
        finish = accept
        starting = Task {
            let speechAllowed: Bool = await withCheckedContinuation { continuation in
                SFSpeechRecognizer.requestAuthorization { continuation.resume(returning: $0 == .authorized) }
            }
            guard !Task.isCancelled, id == attempt else { return }
            guard speechAllowed else { cancel(boardString("请在系统设置中允许 ClassBoard 使用语音识别。")); return }
            let microphoneAllowed: Bool = await withCheckedContinuation { continuation in
                AVAudioSession.sharedInstance().requestRecordPermission { continuation.resume(returning: $0) }
            }
            guard !Task.isCancelled, id == attempt else { return }
            guard microphoneAllowed else { cancel(boardString("请在系统设置中允许使用麦克风。")); return }
            prepare(id)
        }
    }

    private func prepare(_ id: UUID) {
        guard let recognizer = SFSpeechRecognizer(locale: Locale(identifier: "zh-CN")), recognizer.isAvailable else {
            cancel(boardString("中文语音识别暂时不可用，可继续手动输入。"))
            return
        }
        let audio = AVAudioSession.sharedInstance()
        if !Self.audioOwners.isEmpty {
            cancel(boardString("麦克风正在使用，请结束录音或通话后再听写。"))
            return
        }
        self.recognizer = recognizer
        do {
            previousAudio = (audio.category, audio.mode, audio.categoryOptions)
            try audio.setCategory(.playAndRecord, mode: .default, options: [.mixWithOthers, .defaultToSpeaker])
            try audio.setActive(true)
            let capture = AVAudioEngine()
            let input = capture.inputNode
            let format = input.outputFormat(forBus: 0)
            guard format.sampleRate > 0, format.channelCount > 0 else { throw BoardError(boardString("麦克风不可用")) }
            let buffer = SFSpeechAudioBufferRecognitionRequest()
            buffer.shouldReportPartialResults = true
            buffer.requiresOnDeviceRecognition = recognizer.supportsOnDeviceRecognition
            input.installTap(onBus: 0, bufferSize: 1024, format: format) { samples, _ in buffer.append(samples) }
            engine = capture
            request = buffer
            recognition = recognizer.recognitionTask(with: buffer) { [weak self] result, error in
                let value = result?.bestTranscription.formattedString
                let final = result?.isFinal ?? false
                let failed = error != nil
                Task { @MainActor in
                    guard let self, self.attempt == id else { return }
                    if let value { self.transcript = value }
                    if final { self.complete() }
                    else if failed {
                        if self.transcript.isEmpty { self.cancel(boardString("听写中断，请检查网络或麦克风。")) }
                        else { self.complete() }
                    }
                }
            }
            capture.prepare()
            try capture.start()
            status = boardString("正在听写…")
            timeout = Task {
                do { try await Task.sleep(nanoseconds: 30_000_000_000) } catch { return }
                if id == attempt { stopRecording() }
            }
        } catch { cancel(boardString("无法启动听写，请检查麦克风。")) }
    }

    private func stopRecording() {
        guard let engine else { complete(); return }
        engine.stop()
        engine.inputNode.removeTap(onBus: 0)
        self.engine = nil
        request?.endAudio()
        status = boardString("正在整理识别结果…")
        timeout?.cancel()
        let id = attempt
        timeout = Task {
            do { try await Task.sleep(nanoseconds: 1_200_000_000) } catch { return }
            if id == attempt { complete() }
        }
    }

    private func complete() {
        let text = transcript
        let accept = finish
        cancel(text.isEmpty ? boardString("没有识别到文字，可重试。") : "")
        if !text.isEmpty { accept?(text) }
    }

    func cancel(_ reason: String = "") {
        guard listening else { return }
        attempt = UUID()
        starting?.cancel()
        starting = nil
        timeout?.cancel()
        timeout = nil
        if let engine {
            engine.stop()
            engine.inputNode.removeTap(onBus: 0)
        }
        engine = nil
        request?.endAudio()
        request = nil
        recognition?.cancel()
        recognition = nil
        recognizer = nil
        if let (category, mode, options) = previousAudio {
            try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
            try? AVAudioSession.sharedInstance().setCategory(category, mode: mode, options: options)
        }
        previousAudio = nil
        Self.active = nil
        finish = nil
        transcript = ""
        listening = false
        status = reason
    }

    static func appended(_ speech: String, to draft: String, limit: Int) -> String {
        let text = draft.trimmingCharacters(in: .whitespacesAndNewlines)
        let combined = text.isEmpty ? speech : text + " " + speech
        var remaining = limit
        return String(combined.prefix { character in
            remaining -= String(character).utf16.count
            return remaining >= 0
        })
    }
}

@MainActor private struct InboxNotice: View {
    @AppStorage("appearance.family") private var boardFamily = BoardColorFamily.ocean
    @ObservedObject var board: BoardControl
    let title: String
    let messages: [InboxEntry]
    let close: () -> Void
    @Environment(\.scenePhase) private var phase
    @FocusState private var editing: Bool
    @StateObject private var dictation = TeacherDictation()
    @State private var selected: InboxEntry?
    @State private var previewEntry: InboxEntry?
    @State private var draft = ""
    @State private var attempt: InboxReplyAttempt?
    @State private var sending = false
    @State private var status = ""
    @State private var fullScreenReply = false
    @AppStorage("teacher.chat.alerts") private var alertFlags = 0
    @State private var replyWindowStatus = boardString("正在读取白板窗口状态…")

    private func refreshReplyWindow() async {
        guard let entry = selected else { return }
        replyWindowStatus = boardString("正在读取白板窗口状态…")
        while !Task.isCancelled {
            let state = await board.inboxReplyWindow(for: entry.source)
            guard !Task.isCancelled, selected?.id == entry.id else { return }
            replyWindowStatus = state
            do { try await Task.sleep(nanoseconds: 2_500_000_000) } catch { return }
        }
    }

    private func send(_ entry: InboxEntry) {
        let body = InboxReplyAttempt.body(draft)
        guard !body.isEmpty, body.utf16.count <= 300, !sending, !dictation.listening else { return }
        let display = fullScreenReply
        let flags = display ? 0 : alertFlags
        let reply = attempt.flatMap { $0.sourceID == entry.id && $0.text == body && $0.fullScreen == display && $0.alerts == flags ? $0 : nil }
            ?? InboxReplyAttempt(alerts: flags, sourceID: entry.id, text: body, fullScreen: display)
        attempt = reply
        sending = true
        editing = false
        Task {
            defer { sending = false }
            do {
                try await board.sendInboxReply(reply, to: entry.source)
                selected = nil
                draft = ""
                attempt = nil
                fullScreenReply = false
                status = display ? boardString("白板已确认全屏展示。") : boardString("回复已保存，白板联网后可在发件窗口查看。")
            } catch {
                status = (display || error is BoardError || error is InboxReplySourceExpired) ? error.localizedDescription :
                    boardString("回复未获确认，请检查连接、教室权限或服务端版本后重试。")
            }
        }
    }

    @State private var openedRoom: Connection?

    private var singleRoom: Connection? {
        guard let source = messages.first?.source,
              messages.allSatisfy({ $0.source.base == source.base && $0.source.token == source.token }) else { return nil }
        return source
    }

    private func openChat(_ source: Connection) {
        guard selected == nil, openedRoom == nil, !sending else { return }
        guard let current = board.rooms.first(where: { $0.base == source.base && $0.token == source.token }) else {
            status = boardString("无法读取消息，请检查学校服务器和教室权限。")
            return
        }
        openedRoom = current
    }

    // 用背景按钮接收留白点击，不在容器上抢占链接、滚动、回复或查看图片手势。
    @ViewBuilder private func blankArea(_ source: Connection?) -> some View {
        if let source, selected == nil {
            Button { openChat(source) } label: { Color.clear.contentShape(Rectangle()) }
                .buttonStyle(.plain).accessibilityHidden(true)
        }
    }

    var body: some View {
        Group {
            if let openedRoom {
                NativeInbox(board: board, initialRoom: openedRoom, noticeClose: close, directOnly: true)
                    .modifier(BoardAppearance())
            } else {
                notice
            }
        }
        .onAppear { board.inboxNoticeVisible = true }
        .onDisappear { board.inboxNoticeVisible = false }
    }

    private var notice: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text(title).font(.title2.bold()).allowsHitTesting(false)
                Spacer()
                Button(boardString("关闭"), action: close).disabled(sending)
            }
            GeometryReader { area in
                ScrollView {
                    VStack(alignment: .leading, spacing: selected == nil ? 0 : 14) {
                        if let entry = selected {
                            Text(boardString("回复 %@", entry.roomLabel)).font(.headline)
                            MessageBodyText(text: entry.text).foregroundStyle(.secondary)
                            if entry.hasImage { Button(boardString("查看图片")) { previewEntry = entry } }
                            ReplyWindowRow(board: board, room: entry.source, status: $replyWindowStatus)
                                .id(entry.source.base).disabled(sending)
                            ReplyAlerts(flags: $alertFlags, display: $fullScreenReply).disabled(sending)
                            TextField(boardString("输入回复"), text: $draft, axis: .vertical)
                                .lineLimit(3...6).textFieldStyle(.roundedBorder).focused($editing).disabled(sending)
                            Button {
                                editing = false
                                dictation.toggle { draft = TeacherDictation.appended($0, to: draft, limit: 300) }
                            } label: {
                                Label(dictation.listening ? boardString("结束听写") : boardString("语音转文字"), systemImage: "mic")
                            }.disabled(sending)
                            if !dictation.status.isEmpty { Text(dictation.status).font(.footnote) }
                            HStack {
                                Button(boardString("取消回复")) {
                                    dictation.cancel(); selected = nil; draft = ""; attempt = nil; status = ""; fullScreenReply = false
                                }.disabled(sending)
                                Spacer()
                                Button(fullScreenReply ? boardString("发送全屏回复") : boardString("发送回复")) { send(entry) }
                                    .buttonStyle(BoardPressStyle(.prominent)).tint(boardFamily.action)
                                    .disabled(sending || dictation.listening || draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || draft.utf16.count > 300)
                            }
                            Text("\(draft.utf16.count) / 300").font(.caption).foregroundStyle(.secondary)
                        } else {
                            // 消息序号在不同来源可能重复，弹窗快照中的位置固定。
                            ForEach(messages.indices, id: \.self) { index in
                                let entry = messages[index]
                                VStack(alignment: .leading, spacing: 6) {
                                    Button { openChat(entry.source) } label: {
                                        Label(entry.roomLabel, systemImage: "bubble.left").font(.headline)
                                    }
                                    .buttonStyle(.plain)
                                    .accessibilityHint(boardString("打开历史对话"))
                                    MessageBodyText(text: entry.text)
                                        .contentShape(Rectangle())
                                        .onTapGesture { openChat(entry.source) }
                                    if entry.hasImage { Button(boardString("查看图片")) { previewEntry = entry } }
                                    Button(boardString("回复")) { selected = entry; status = "" }.buttonStyle(BoardPressStyle(.bordered))
                                }.frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.vertical, 8)
                                .background { blankArea(entry.source) }
                                Divider()
                            }
                        }
                    }.frame(maxWidth: .infinity, minHeight: area.size.height, alignment: .topLeading)
                        .background { blankArea(singleRoom) }
                }.scrollDismissesKeyboard(.interactively)
            }
            if sending { ProgressView(boardString("正在发送…")) }
            if !status.isEmpty { Text(status).font(.footnote) }
        }
        .padding(24)
        .background { blankArea(singleRoom) }
        .background { BoardBackdrop() }
        .modifier(BoardAppearance())
        .sheet(item: $previewEntry) { entry in InboxGallery(board: board, entry: entry, photos: messages) }
        .task(id: selected?.id) { await refreshReplyWindow() }
        .onDisappear {
            dictation.cancel()
            // 弹窗提醒被关闭后同步推进消息中心已读游标，避免重复显示红点。
            let defaults = UserDefaults.standard
            var maxByKey: [String: Int64] = [:]
            for m in messages {
                let key = m.source.inboxKey + ".seen"
                maxByKey[key] = max(maxByKey[key] ?? 0, m.id)
            }
            for (key, id) in maxByKey {
                let cur = defaults.string(forKey: key).flatMap { Int64($0) } ?? 0
                if id > cur { defaults.set(String(id), forKey: key) }
            }
        }
        .onChange(of: phase) { if $0 == .background { dictation.cancel() } }
    }
}

// 接收系统「分享 / 打开方式」传入的图片、音频或文件，复制到临时目录并按 UTType 分流到对应媒体页。
@MainActor final class SharedIncomingItem: ObservableObject {
    static let shared = SharedIncomingItem()
    enum Kind { case image, audio, file }
    @Published var stagedFileURL: URL?

    // 共享入口持有临时副本。替换草稿时只能清理应用创建的文件，不能删除来源文件。
    func replaceStagedFile(with url: URL?) {
        if let old = stagedFileURL, old != url {
            try? FileManager.default.removeItem(at: old.deletingLastPathComponent())
        }
        stagedFileURL = url
    }

    static func stageIncomingURL(_ url: URL) -> (url: URL, kind: Kind)? {
        guard url.isFileURL else { return nil }
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let name = url.lastPathComponent.isEmpty ? "shared-file" : url.lastPathComponent
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("cb-share-\(UUID().uuidString)", isDirectory: true)
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            // 先保留应用自己的副本，后续切换页面或等待选班不再依赖系统分享入口的临时访问权限。
            let dst = dir.appendingPathComponent(name)
            try FileManager.default.copyItem(at: url, to: dst)
            let type = (try? url.resourceValues(forKeys: [.contentTypeKey]).contentType)
                ?? UTType(filenameExtension: url.pathExtension)
            let kind: Kind
            if let type, type.conforms(to: .image) { kind = .image }
            else if let type, type.conforms(to: .audio) { kind = .audio }
            else { kind = .file }
            return (dst, kind)
        } catch {
            try? FileManager.default.removeItem(at: dir)
            return nil
        }
    }
}

@MainActor private final class ShortcutNavigation: ObservableObject {
    static let shared = ShortcutNavigation()
    enum Destination: Equatable {
        case inbox, boardPreview
        case inboxRoom(String)
        case switchClass(String)
        case sendText(String)
        case sharedImage(URL)
        case sharedAudio(URL)
        case sharedFile(URL)
    }
    @Published var destination: Destination?
}

struct OpenBoardInboxIntent: AppIntent {
    static var title: LocalizedStringResource = "打开白板消息"
    static var openAppWhenRun: Bool { true }

    @MainActor func perform() async throws -> some IntentResult {
        ShortcutNavigation.shared.destination = .inbox
        return .result()
    }
}

struct OpenBoardPreviewIntent: AppIntent {
    static var title: LocalizedStringResource = "查看白板画面"
    static var openAppWhenRun: Bool { true }

    @MainActor func perform() async throws -> some IntentResult {
        ShortcutNavigation.shared.destination = .boardPreview
        return .result()
    }
}

struct SwitchBoardClassIntent: AppIntent {
    static var title: LocalizedStringResource = "切换班级"
    static var openAppWhenRun: Bool { true }

    @Parameter(title: "班级", requestValueDialog: "要切换到哪个班级？请说出班级名称或编号。")
    var className: String

    @MainActor func perform() async throws -> some IntentResult {
        ShortcutNavigation.shared.destination = .switchClass(className)
        return .result()
    }
}

struct SendBoardTextIntent: AppIntent {
    static var title: LocalizedStringResource = "发送文字消息"
    static var openAppWhenRun: Bool { true }

    @Parameter(title: "消息正文", requestValueDialog: "要向当前班级发送什么文字？")
    var text: String

    @MainActor func perform() async throws -> some IntentResult {
        ShortcutNavigation.shared.destination = .sendText(text)
        return .result()
    }
}

struct ClassBoardShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: OpenBoardInboxIntent(), phrases: [
            "用\(.applicationName)打开白板消息",
            "查看\(.applicationName)的白板消息"
        ], shortTitle: "白板消息", systemImageName: "tray")
        AppShortcut(intent: OpenBoardPreviewIntent(), phrases: [
            "用\(.applicationName)查看白板画面",
            "打开\(.applicationName)的白板画面"
        ], shortTitle: "白板画面", systemImageName: "display")
        AppShortcut(intent: SwitchBoardClassIntent(), phrases: [
            "用\(.applicationName)切换班级"
        ], shortTitle: "切换班级", systemImageName: "arrow.left.arrow.right")
        AppShortcut(intent: SendBoardTextIntent(), phrases: [
            "用\(.applicationName)发送文字消息"
        ], shortTitle: "发送文字消息", systemImageName: "paperplane")

    }
}

struct BoardStatusEvent: Identifiable, Hashable {
    let id: Int64
    let roomId: String
    let roomLabel: String
    let online: Bool
    let date: Date
}

@MainActor private struct BoardStatusNotifyFields: View {
    @ObservedObject var board: BoardControl
    let room: Connection
    var refreshTrigger: Int = 0
    @State private var enabled = true
    @State private var loaded = false
    @State private var busy = false
    @State private var loadingEvents = false
    @State private var events: [BoardStatusEvent] = []
    @State private var showAllEvents = false
    @State private var statusMessage = ""

    private static let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateStyle = .short
        f.timeStyle = .short
        return f
    }()

    var body: some View {
        Group {
            Toggle(boardString("开启状态通知"), isOn: Binding(
                get: { enabled },
                set: { val in Task { await updateNotify(val ? "on" : "off") } }
            )).disabled(busy || !loaded)
            HStack {
                Text(boardString("上线与下线记录"))
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                Spacer()
                Button {
                    Task {
                        if !loaded { await updateNotify("status") }
                        await loadEvents()
                    }
                } label: {
                    Label(boardString("刷新"), systemImage: "arrow.clockwise")
                        .font(.footnote)
                }
                .buttonStyle(.borderless)
                .disabled(loadingEvents || busy)
            }
            if loadingEvents && events.isEmpty {
                ProgressView()
            } else if events.isEmpty {
                Text(boardString("暂无上线或下线记录"))
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            } else {
                let shown = showAllEvents ? events : Array(events.prefix(8))
                ForEach(shown) { ev in
                    HStack(spacing: 8) {
                        Circle()
                            .fill(ev.online ? Color.green : Color.secondary.opacity(0.6))
                            .frame(width: 8, height: 8)
                        Text(ev.roomLabel)
                            .font(.subheadline)
                            .lineLimit(1)
                        Text(ev.online ? boardString("已上线") : boardString("已下线"))
                            .font(.caption.weight(.medium))
                            .foregroundStyle(ev.online ? Color.green : Color.secondary)
                        Spacer()
                        Text(Self.timeFormatter.string(from: ev.date))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                if events.count > 8 {
                    Button {
                        withAnimation(.easeInOut(duration: 0.15)) { showAllEvents.toggle() }
                    } label: {
                        Text(showAllEvents ? boardString("收起记录") : String(format: boardString("展开全部（共 %d 条）"), events.count))
                            .font(.footnote)
                    }
                    .buttonStyle(.borderless)
                }
            }
            if !statusMessage.isEmpty {
                Text(statusMessage).font(.footnote).foregroundStyle(.secondary)
            }
        }
        .task(id: "\(room.inboxKey)-\(refreshTrigger)") {
            await updateNotify("status")
            await loadEvents()
        }
    }

    private func updateNotify(_ command: String) async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        do {
            enabled = try await board.bootNotifySettings(room, command: command)
            loaded = true
            statusMessage = ""
        } catch {
            if !Task.isCancelled { statusMessage = error.localizedDescription }
        }
    }

    private func loadEvents() async {
        guard !loadingEvents else { return }
        loadingEvents = true
        defer { loadingEvents = false }
        do {
            events = try await board.boardStatusEvents(room)
            statusMessage = ""
        } catch {
            if !Task.isCancelled { statusMessage = error.localizedDescription }
        }
    }
}

@MainActor private struct BarkSettingsFields: View {
    @ObservedObject var board: BoardControl
    let room: Connection
    @State private var barkAddress = ""
    @State private var barkEnabled: Bool?
    @State private var barkIncludeContent = false
    @State private var barkBusy = false
    @State private var barkStatus = ""

    var body: some View {
        Group {
            if let barkEnabled {
                Label(barkEnabled ? boardString("Bark 已配置") : boardString("Bark 未配置"), systemImage: barkEnabled ? "bell.badge" : "bell.slash")
            }
            SecureField(boardString("粘贴 Bark 推送地址"), text: $barkAddress)
                .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
            BoardRowButton(barkEnabled == true ? boardString("更新推送地址") : boardString("启用 Bark")) {
                Task { await saveBark() }
            }.disabled(barkBusy || barkAddress.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            if barkEnabled == true {
                Toggle(boardString("推送消息内容"), isOn: Binding(
                    get: { barkIncludeContent },
                    set: { next in Task { await updateBark(next ? "content\n1" : "content\n0") } }
                ))
                .disabled(barkBusy)
                BoardRowButton(boardString("关闭 Bark"), role: .destructive) { Task { await updateBark("disable") } }
                    .disabled(barkBusy)
            }
            if barkBusy { ProgressView() }
            if !barkStatus.isEmpty { Text(barkStatus).font(.footnote).foregroundStyle(.secondary) }
            Text(boardString("在 Bark App 复制 api.day.app 的推送地址。白板上线/下线始终直接推送状态内容；白板来信和教师私聊可手动控制是否推送正文。"))
                .font(.footnote).foregroundStyle(.secondary)
        }
        .task { await updateBark("status") }
    }

    private func saveBark() async {
        let input = barkAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URLComponents(string: input), url.scheme?.lowercased() == "https",
              url.host?.lowercased() == "api.day.app", url.port == nil || url.port == 443,
              url.user == nil, url.password == nil,
              let key = url.percentEncodedPath.split(separator: "/").first,
              key.range(of: "^[A-Za-z0-9_-]{8,128}$", options: .regularExpression) != nil else {
            barkStatus = boardString("请粘贴 Bark 提供的 https://api.day.app/ 推送地址。")
            return
        }
        await updateBark("set\n" + String(key))
    }

    private func updateBark(_ command: String) async {
        guard !barkBusy else { return }
        barkBusy = true
        barkStatus = ""
        defer { barkBusy = false }
        do {
            let state = try await board.barkSettings(room, command: command)
            barkEnabled = state.enabled
            barkIncludeContent = state.includeContent
            if command.hasPrefix("set\n") || command == "disable" { barkAddress = "" }
        } catch {
            if !Task.isCancelled { barkStatus = error.localizedDescription }
        }
    }

}

@MainActor private struct StorageManagement: View {
    let room: Connection?
    @AppStorage("storage.days") private var days = 30
    @AppStorage("storage.mb") private var cap = 512
    @State private var parts: [InboxLocalCache.Part] = []
    @State private var pending: InboxLocalCache.Part?
    @State private var busy = false
    @State private var failed = false

    private func reload(_ part: InboxLocalCache.Part? = nil) {
        guard !busy else { return }
        busy = true
        let source = room
        InboxLocalCache.io.async {
            let result = try? InboxLocalCache.manage(source, removing: part)
            DispatchQueue.main.async {
                if let result { parts = result }
                failed = result == nil
                busy = false
            }
        }
    }

    var body: some View {
        Form {
            Section {
                Picker(boardString("缓存保留时间"), selection: $days) {
                    ForEach([7,30,90,0], id: \.self) { d in
                        Text(boardString(d == 0 ? "长期保留" : "\(d) 天")).tag(d)
                    }
                }
                Picker(boardString("缓存空间上限"), selection: $cap) {
                    ForEach([256,512,1024,2048,0], id: \.self) { value in
                        Text(value == 0 ? boardString("不限") : "\(value) MB").tag(value)
                    }
                }
            } footer: { Text(boardString("自动清理按文件最后更新时间执行，缩小上限可能立即清理旧缓存。")) }
            Section {
                if busy { ProgressView() }
                if failed { Button(boardString("清理失败，请重试")) { reload() } }
                ForEach(parts) { part in
                    Button { pending = part } label: {
                        HStack {
                            Text(part.title).foregroundStyle(.primary)
                            Spacer()
                            Text(ByteCountFormatter.string(fromByteCount: part.bytes, countStyle: .file))
                                .monospacedDigit()
                        }.frame(minHeight: 44)
                    }.disabled(part.bytes == 0)
                }
            } footer: { Text(boardString("仅清理本机副本。全部缓存涉及所有账号，不含旧版发送副本。不会删除服务器消息、草稿或个人素材。")) }
        }
        .disabled(busy)
        .navigationTitle(boardString("存储管理"))
        .onAppear { reload() }
        .onChange(of: days) { _ in reload() }
        .onChange(of: cap) { _ in reload() }
        .alert(item: $pending) { item in
            Alert(title: Text(boardString("清理本机数据？")), message: Text(item.title),
                  primaryButton: .destructive(Text(boardString("清理"))) { reload(item) },
                  secondaryButton: .cancel(Text(boardString("取消"))))
        }
    }
}

@MainActor private struct BoardSettings: View {
    @ObservedObject var board: BoardControl
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @AppStorage(BoardLanguage.storageKey) private var language = BoardLanguage.system
    @AppStorage("appearance.theme") private var appearance = "system"
    @AppStorage("appearance.font") private var fontSize = "system"
    @AppStorage("appearance.chatFont") private var chatFontSize: Double = 18
    @AppStorage("appearance.family") private var family = BoardColorFamily.ocean
    @AppStorage("appearance.textTone") private var textTone = BoardTextTone.system
    @AppStorage("teacher.inbox.boardStatusExpanded") private var boardStatusExpanded = false
    @AppStorage("notify.localBoardStatus") private var localBoardStatusNotify = true

    private var accountSummary: String {
        if board.hasSchoolSession {
            return board.signedInUser.isEmpty ? (board.schoolOrigin?.host ?? boardString("已登录")) : board.signedInUser
        }
        return boardString("未登录")
    }

    var body: some View {
        NavigationStack {
            Form {
                Section(boardString("账户与教室")) {
                    NavigationLink {
                        AccountManagementView(board: board, closeSettings: { dismiss() })
                    } label: {
                        HStack {
                            Label(boardString("账户管理"), systemImage: "person.crop.circle")
                            Spacer()
                            Text(accountSummary).foregroundStyle(.secondary).lineLimit(1)
                        }
                    }
                }
                if board.hasSchoolSession, let origin = board.schoolOrigin, !board.schoolToken.isEmpty {
                    AvatarSettingsSection(board: board, origin: origin, token: board.schoolToken)
                }
                Section {
                    NavigationLink {
                        StorageManagement(room: board.rooms.first { $0.serverOrigin == board.schoolOrigin && $0.token == board.schoolToken && !$0.token.isEmpty })
                    } label: { Label(boardString("存储管理"), systemImage: "internaldrive") }
                }
                Section(boardString("语言")) {
                    Picker(boardString("界面语言"), selection: $language) {
                        Text(boardString("跟随系统")).tag(BoardLanguage.system)
                        Text(verbatim: "简体中文").tag(BoardLanguage.chinese)
                        Text(verbatim: "English").tag(BoardLanguage.english)
                    }
                }
                Section(boardString("外观")) {
                    Picker(boardString("显示模式"), selection: $appearance) {
                        Text(boardString("跟随系统")).tag("system")
                        Text(boardString("浅色")).tag("light")
                        Text(boardString("夜间")).tag("dark")
                    }
                    Picker(boardString("界面字号"), selection: $fontSize) {
                        Text(boardString("系统字号")).tag("system")
                        Text(boardString("大")).tag("large")
                        Text(boardString("更大")).tag("larger")
                    }
                    Picker(boardString("聊天字号"), selection: $chatFontSize) {
                        Text(boardString("小")).tag(16.0)
                        Text(boardString("标准")).tag(18.0)
                        Text(boardString("稍大")).tag(20.0)
                        Text(boardString("大")).tag(22.0)
                        Text(boardString("特大")).tag(24.0)
                    }
                    Picker(boardString("界面色系"), selection: $family) {
                        ForEach(BoardColorFamily.allCases) { option in
                            Label { Text(option.title) } icon: {
                                Image(systemName: "circle.fill").foregroundStyle(option.tint(colorScheme))
                            }.tag(option)
                        }
                    }
                    Picker(boardString("正文颜色"), selection: $textTone) {
                        ForEach(BoardTextTone.allCases) { option in
                            Label { Text(option.title) } icon: {
                                Image(systemName: "textformat").foregroundStyle(option.color(colorScheme))
                            }.tag(option)
                        }
                    }
                    DisclosureGroup {
                        Text(board.text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                             ? boardString("请同学们翻开课本，准备上课。") : board.text)
                            .font(.body)
                            .foregroundStyle(textTone.color(colorScheme))
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(12)
                            .background(BoardPalette.surface, in: RoundedRectangle(cornerRadius: 12))
                    } label: {
                        Label(boardString("课堂通知预览"), systemImage: "text.bubble")
                    }
                    BoardRowButton(boardString("恢复默认外观")) {
                        appearance = "system"
                        fontSize = "system"
                        family = .ocean
                        textTone = .system
                    }
                }
                Section(boardString("通知")) {
                    BackgroundRefreshSettingsRow(hasSchoolRooms: board.rooms.contains { $0.roomId != nil && !$0.token.isEmpty })
                    Toggle(boardString("本机推送白板状态"), isOn: $localBoardStatusNotify)
                    if let room = board.connection, room.roomId != nil {
                        DisclosureGroup(boardString("白板状态通知"), isExpanded: $boardStatusExpanded) {
                            BoardStatusNotifyFields(board: board, room: room)
                        }
                        NavigationLink {
                            Form { Section { BarkSettingsFields(board: board, room: room) } }
                                .boardForm().boardBar().navigationTitle(boardString("Bark 通知"))
                        } label: { Label(boardString("Bark 通知"), systemImage: "bell.badge") }
                    } else {
                        Label(boardString("Bark 通知需先连接学校班级"), systemImage: "bell")
                            .foregroundStyle(.secondary)
                    }
                }
                Section(boardString("支持")) {
                    NavigationLink { NetworkCheck(board: board) } label: { Label(boardString("网络诊断"), systemImage: "network") }
                    NavigationLink { BoardHelp() } label: { Label(boardString("使用帮助"), systemImage: "questionmark.circle") }
                    NavigationLink { BoardAbout(board: board) } label: { Label(boardString("关于课堂白板"), systemImage: "info.circle") }
                }
            }
            .pickerStyle(.navigationLink)
            .boardForm().boardBar().navigationTitle(boardString("设置"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button(boardString("完成")) { dismiss() } } }
            .task { await board.refreshAccountInfo() }
        }
    }
}

@MainActor private struct TeacherNicknameRow: View {
    @ObservedObject var board: BoardControl
    @State private var draft = ""
    @State private var original: String?
    @State private var busy = false
    @State private var note = ""

    private func sync(save: Bool) async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        let name = draft.trimmingCharacters(in: .whitespacesAndNewlines)
        do {
            let result = try await board.accountNickname(save ? name : nil)
            draft = result
            original = result
            note = save ? boardString("昵称已保存。") : ""
        } catch is CancellationError {
            return
        } catch {
            note = (error as? BoardError)?.message ?? error.localizedDescription
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            TextField(boardString("白板昵称"), text: $draft)
                .disabled(original == nil || busy)
                .onChange(of: draft) { _ in if draft != original { note = "" } }
            Text(boardString("最多 20 个字符，所有班级共用。留空显示「教师」。"))
                .font(.footnote).foregroundStyle(.secondary)
            if !note.isEmpty { Text(note).font(.footnote) }
        }
        BoardRowButton(boardString(original == nil ? "读取昵称" : "保存昵称")) {
            Task { await sync(save: original != nil) }
        }
        .disabled(busy || original == draft)
        .task { await sync(save: false) }
    }
}

// 只解析白板协议中已知的状态。断网、权限失效和异常响应都不等同于离线。
private enum AccountPresence {
    case online, offline, unknown

    static func parse(_ raw: String) -> AccountPresence {
        let fields = raw.components(separatedBy: "|")
        guard fields.count == 2, Int(fields[1]) != nil else { return .unknown }
        switch fields[0] {
        case "idle", "text", "read", "photo", "audio": return .online
        case "offline": return .offline
        default: return .unknown
        }
    }
}

@MainActor private struct AccountRoomList: View {
    @ObservedObject var board: BoardControl
    @Environment(\.scenePhase) private var phase
    @State private var states: [String: AccountPresence] = [:]
    @State private var additional: [Connection] = []
    @State private var failed = false

    // 本机移除的班级仅展示授权状态，不恢复其控制入口或修改当前班级。
    private var rooms: [Connection] {
        let saved = Set(board.rooms.map(\.base))
        return board.rooms + additional.filter {
            $0.token == board.schoolToken && $0.serverOrigin == board.schoolOrigin && !saved.contains($0.base)
        }
    }

    private var identity: [String] {
        guard phase == .active else { return [] }
        return [board.schoolOrigin?.absoluteString ?? "", board.schoolToken] + board.rooms.map(\.inboxKey)
    }

    private func poll() async {
        states.removeAll()
        guard phase == .active else { return }
        let session = identity
        while !Task.isCancelled {
            // 每个学校会话只请求一次。手动配对的局域网白板单独读取状态。
            var groups: [String: (URL, String)] = [:]
            if let origin = board.schoolOrigin, !board.schoolToken.isEmpty {
                groups[board.schoolToken] = (origin, board.schoolToken)
            }
            for item in board.rooms {
                if let origin = item.serverOrigin { groups[item.token] = (origin, item.token) }
            }
            var next: [String: AccountPresence] = [:]
            var authorized: [Connection] = []
            var hadError = false
            for (origin, token) in groups.values {
                guard !Task.isCancelled, session == identity else { return }
                do {
                    let rows = try await board.roomStates(origin: origin, token: token)
                    for item in rows {
                        next[item.source.inboxKey] = item.online ? .online : .offline
                        authorized.append(item.source)
                    }
                } catch { hadError = true }
            }
            guard !Task.isCancelled, session == identity else { return }
            additional = authorized
            failed = hadError
            states = next
            for room in board.rooms where room.serverOrigin == nil {
                let reply = try? await board.call(room, "status", observing: true, allowLocal: false)
                guard !Task.isCancelled, session == identity else { return }
                states[room.inboxKey] = reply.map(AccountPresence.parse) ?? .unknown
            }
            do { try await Task.sleep(nanoseconds: 10_000_000_000) } catch { return }
        }
    }

    private func row(_ room: Connection) -> some View {
        let status = states[room.inboxKey] ?? .unknown
        return HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(room.label)
                    if board.connection?.base == room.base {
                        Text(boardString("当前")).font(.caption2).padding(.horizontal, 6).padding(.vertical, 2)
                            .background(Color.accentColor.opacity(0.16), in: Capsule())
                            .foregroundStyle(.tint)
                    }
                }
                Text(room.roomId != nil
                     ? (board.isOwnedSchoolRoom(room) ? boardString("编号：%@ · 可同步管理", room.roomId ?? "") : boardString("编号：%@ · 授权教室", room.roomId ?? ""))
                     : room.base.absoluteString)
                    .font(.caption).foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
            HStack(spacing: 4) {
                Circle().fill(status == .online ? Color.green : Color.secondary)
                    .frame(width: 7, height: 7).accessibilityHidden(true)
                Text(status == .online ? boardString("在线") : status == .offline ? boardString("离线") : boardString("未知"))
                    .font(.caption.weight(.medium))
            }.fixedSize()
        }
    }

    var body: some View {
        let items = rooms
        let online = items.filter { states[$0.inboxKey] == .online }.count
        let known = items.contains { (states[$0.inboxKey] ?? .unknown) != .unknown }
        Section {
            if items.isEmpty { Text(boardString("暂无已连接的班级。")).foregroundStyle(.secondary) }
            ForEach(items, id: \.base) { room in
                if board.rooms.contains(where: { $0.base == room.base }) {
                    NavigationLink { RoomEditor(board: board, room: room) } label: { row(room) }
                } else { row(room) }
            }
            if failed { Text(boardString("无法读取授权教室。")).font(.footnote).foregroundStyle(.secondary) }
        } header: {
            HStack {
                Text(boardString("管理中的班级"))
                Spacer()
                if !items.isEmpty {
                    Text(boardString("在线") + (known ? " \(online)/\(items.count)" : " —/\(items.count)")).monospacedDigit()
                }
            }
        }
        .task(id: identity) { await poll() }
    }
}

@MainActor private struct AccountManagementView: View {
    @ObservedObject var board: BoardControl
    let closeSettings: () -> Void
    @State private var newRoomId = ""
    @State private var newRoomLabel = ""
    @State private var newRoomPass = ""
    @State private var lanAddress = ""
    @State private var lanPin = ""
    @State private var lanNickname = ""
    @State private var working = false
    @State private var feedback = ""
    @State private var feedbackError = false
    @State private var confirmSignOut = false

    private func runTask(_ action: @escaping () async throws -> String) {
        guard !working else { return }
        working = true
        feedback = ""
        feedbackError = false
        Task {
            defer { working = false }
            do {
                feedback = try await action()
                feedbackError = false
            } catch {
                feedback = (error as? BoardError)?.message ?? error.localizedDescription
                feedbackError = true
            }
        }
    }

    var body: some View {
        Form {
            Section(boardString("已登录账号")) {
                if board.hasSchoolSession {
                    LabeledContent(boardString("教师账号"), value: board.signedInUser.isEmpty ? boardString("读取中…") : board.signedInUser)
                    if let origin = board.schoolOrigin {
                        LabeledContent(boardString("学校服务器"), value: origin.absoluteString)
                    }
                    TeacherNicknameRow(board: board).id(board.schoolToken)
                    BoardRowButton(boardString("退出登录"), role: .destructive) {
                        confirmSignOut = true
                    }.disabled(working || board.busy)
                } else {
                    Text(boardString("当前未登录学校教师账号。")).foregroundStyle(.secondary)
                }
            }
            AccountRoomList(board: board)
            if board.hasSchoolSession {
                Section(boardString("添加新教室（同步到服务端）")) {
                    TextField(boardString("教室编号（小写字母、数字或连字符）"), text: $newRoomId)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                    TextField(boardString("教室名称"), text: $newRoomLabel)
                    SecureField(boardString("白板登录密码（至少 10 位）"), text: $newRoomPass)
                    BoardRowButton(boardString("注册并添加教室")) {
                        let id = newRoomId, label = newRoomLabel, pw = newRoomPass
                        runTask {
                            try await board.createSchoolRoom(id: id, label: label, password: pw)
                            newRoomId = ""; newRoomLabel = ""; newRoomPass = ""
                            return boardString("教室已注册并同步到列表，当前选中班级保持不变。")
                        }
                    }.disabled(working)
                }
            }
            Section(boardString("添加局域网教室")) {
                TextField(boardString("局域网白板 IPv4 地址"), text: $lanAddress)
                    .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                SecureField(boardString("8 位配对码"), text: $lanPin).keyboardType(.numberPad)
                TextField(boardString("教室名称（可选）"), text: $lanNickname)
                BoardRowButton(boardString("配对并添加局域网教室")) {
                    let addr = lanAddress, pin = lanPin, nick = lanNickname
                    runTask {
                        try await board.addLocalRoom(address: addr, pin: pin, nickname: nick)
                        lanAddress = ""; lanPin = ""; lanNickname = ""
                        return boardString("局域网教室已添加，当前选中班级保持不变。")
                    }
                }.disabled(working)
            }
            if working { ProgressView(boardString("正在同步…")) }
            if !feedback.isEmpty {
                Text(feedback).foregroundStyle(feedbackError ? .red : .secondary)
            }
        }
        .boardForm()
        .boardBar()
        .navigationTitle(boardString("账户管理"))
        .task { await board.refreshAccountInfo() }
        .alert(boardString("确认退出登录？"), isPresented: $confirmSignOut) {
            Button(boardString("取消"), role: .cancel) {}
            Button(boardString("退出登录"), role: .destructive) {
                do {
                    try board.signOut()
                    if board.connection == nil { closeSettings() }
                } catch {
                    feedback = (error as? BoardError)?.message ?? error.localizedDescription
                    feedbackError = true
                }
            }
        } message: { Text(boardString("将清除本机的学校教师登录会话与该学校教室，保留局域网白板配对。")) }
    }
}

private struct BoardHelp: View {
    var body: some View {
        Form {
            Section(boardString("连接与切换班级")) {
                Text(boardString("用学校 HTTPS 地址和教师账号登录，或扫描白板二维码。局域网直连时输入白板显示的地址和配对码。"))
                Text(boardString("点左上角切换班级。可在管理班级中修改本机名称。"))
            }
            Section(boardString("看白板与收件")) {
                Text(boardString("在首页点「看白板」，可全屏查看白板。按需开启声音监听或桌面操控。"))
                Text(boardString("操控时单指点击或拖拽白板，双指平移或缩放手机画面。"))
                Text(boardString("在底栏左右滑动切换页面。通话和白板消息页从左边缘右滑返回。"))
                Text(boardString("视频默认自动选择画面通道。也可在通话前或通话中指定 HTTPS 或 WebRTC。"))
                Text(boardString("从「白板消息」按班级查看消息、图片和回复。点图片后可双指缩放。"))
            }
            Section(boardString("发送和调整图片")) {
                Text(boardString("在「图片与语音」发送图片后，点底部的「调整白板图片」。在独立预览内拖动，或用方向、缩放和居中按钮调整白板上的图片。"))
            }
            Section(boardString("通知与排查")) {
                Text(boardString("可在「设置 → 通知」开启后台刷新与本地通知，由 iOS 定期在后台拉取白板消息并弹出提醒（频率由系统调度，上滑强退 App 会暂停）。如需锁屏秒级到达，请同时配置「Bark 通知」。白板离线时，先检查接收端是否运行及学校连接是否正常。"))
            }
        }
        .boardForm().boardBar().navigationTitle(boardString("使用帮助"))
    }
}

@MainActor private struct NetworkCheck: View {
    @ObservedObject var board: BoardControl
    @State private var result = ""
    @State private var run = 0
    @State private var busy = false
    var body: some View {
        Form {
            Section(board.connection?.label ?? boardString("未选择教室")) {
                Text(result).monospacedDigit().textSelection(.enabled)
                if busy { ProgressView() }
                Button(boardString("重新检测")) { run += 1 }.disabled(busy || board.connection == nil)
            }
            Section { Text(boardString("只读检测。耗时包含服务器处理时间，不发送操控指令。")) }
        }
        .boardForm().boardBar().navigationTitle(boardString("网络诊断"))
        .task(id: run) {
            guard let room = board.connection else { return }
            busy = true
            defer { busy = false }
            result = boardString("正在检测…")
            do {
                let start = ProcessInfo.processInfo.systemUptime
                let state = try await board.call(room, "status", observing: true, allowLocal: false)
                let ms = Int((ProcessInfo.processInfo.systemUptime - start) * 1000)
                try Task.checkCancellation()
                let local = room.base.scheme == "http"
                result = (local ? "LAN" : "HTTPS") + "  \(ms) ms\n" + boardString(state.hasPrefix("offline|") ? "白板离线" : "白板在线")
                // 与 Android 一致，握手包含首条 photo1，RTT 只计复用连接的探测。
                guard !local else { return }
                let handshake = ProcessInfo.processInfo.systemUptime
                guard let socket = board.openPhotoSocket(room) else { throw URLError(.cannotConnectToHost) }
                let limit = Task {
                    try? await Task.sleep(nanoseconds: 7_000_000_000)
                    if !Task.isCancelled { socket.cancel(with: .goingAway, reason: nil) }
                }
                defer { limit.cancel(); socket.cancel(with: .normalClosure, reason: nil) }
                guard case .string("photo1") = try await socket.receive() else { throw URLError(.badServerResponse) }
                let handshakeMs = Int((ProcessInfo.processInfo.systemUptime - handshake) * 1000)
                var samples = [Int]()
                for _ in 0..<3 {
                    try Task.checkCancellation()
                    let tick = ProcessInfo.processInfo.systemUptime
                    try await socket.send(.data(Data([63])))
                    guard case .string(let text) = try await socket.receive(), text.hasPrefix("200|") else { throw URLError(.badServerResponse) }
                    samples.append(Int((ProcessInfo.processInfo.systemUptime - tick) * 1000))
                }
                try Task.checkCancellation()
                result += "\nWSS  \(handshakeMs) ms\nRTT  " + samples.map { "\($0) ms" }.joined(separator: " / ")
            } catch {
                if !Task.isCancelled { result += "\n" + boardString("检测未完成，请检查网络和教室权限。") }
            }
        }
    }
}

@MainActor private struct BoardAbout: View {
    @ObservedObject var board: BoardControl
    @State private var serverVersion = "—"
    @State private var boardVersion = "—"
    @State private var loading = false
    private var version: String { Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "—" }
    private var build: String { Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "—" }

    private func reloadVersions() async {
        loading = true
        let result = await board.fetchVersions(for: board.connection)
        serverVersion = result.server
        boardVersion = result.board
        loading = false
    }

    var body: some View {
        Form {
            Section {
                Label(boardString("课堂白板"), systemImage: "display").font(.title2.weight(.semibold))
                Text(boardString("查看白板、发送课堂素材、安排定时任务和回复班级消息。"))
                    .foregroundStyle(.secondary)
                LabeledContent(boardString("控制端版本"), value: "v" + version)
                LabeledContent(boardString("构建号"), value: build)
                LabeledContent(boardString("服务端"), value: serverVersion)
                LabeledContent(board.connection.map { boardString("白板端（%@）", $0.label) } ?? boardString("白板端"), value: boardVersion)
            }
            Section {
                BoardRowButton(loading ? boardString("正在刷新版本…") : boardString("刷新版本信息")) {
                    Task { await reloadVersions() }
                }.disabled(loading)
                if let project = URL(string: "https://github.com/morpheusyeh/ClassBoard") {
                    Link(destination: project) { Label(boardString("项目主页"), systemImage: "arrow.up.right.square") }
                        .buttonStyle(BoardPressStyle(.row)).listRowInsets(EdgeInsets())
                }
            }
        }
        .boardForm().boardBar().navigationTitle(boardString("关于课堂白板"))
        .task { await reloadVersions() }
    }
}

@MainActor private struct ControlView: View {
    @StateObject private var board = BoardControl()
    @StateObject private var shortcuts = ShortcutNavigation.shared
    @Environment(\.scenePhase) private var phase
    @Environment(\.dynamicTypeSize) private var textSize
    @AppStorage(BoardLanguage.storageKey) private var language = BoardLanguage.system
    @AppStorage("appearance.theme") private var appearance = "system"
    @State private var showSettings = false
    @State private var managing = false
    @State private var scanner = false

    private struct ShortcutMessage {
        let room: Connection
        let text: String
    }
    @State private var shortcutMessage: ShortcutMessage?
    @State private var confirmShortcutSend = false

    private func handleShortcut(_ destination: ShortcutNavigation.Destination?) {
        switch destination {
        case .switchClass(let name):
            shortcuts.destination = nil
            let query = name.trimmingCharacters(in: .whitespacesAndNewlines)
            let matches = board.rooms.filter { room in
                [room.roomId, room.alias, room.name, room.label].compactMap { $0 }.contains {
                    $0.compare(query, options: [.caseInsensitive, .widthInsensitive]) == .orderedSame
                }
            }
            guard !query.isEmpty, matches.count == 1, let room = matches.first else {
                board.status = matches.count > 1 ? boardString("有多个班级匹配，请使用完整的班级名称或编号。") :
                    boardString("找不到这个班级，请先连接教室，并核对班级名称或编号。")
                return
            }
            guard !board.busy else { board.status = boardString("请等当前操作完成后再切换班级。"); return }
            if board.connection?.base != room.base { board.choose(room) }
            board.status = boardString("当前班级：%@", room.label)
        case .sendText(let text):
            shortcuts.destination = nil
            guard !confirmShortcutSend else { return }
            guard let room = board.connection else { board.status = boardString("请先连接要接收文字的教室。"); return }
            let value = text.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !value.isEmpty, value.utf16.count <= 600,
                  value.components(separatedBy: "\n").count <= 16 else {
                board.status = boardString("请输入 1 至 600 个字符，最多 16 行。")
                return
            }
            shortcutMessage = ShortcutMessage(room: room, text: value)
            confirmShortcutSend = true
        default: break
        }
    }

    var body: some View {
        NavigationStack {
            Group {
                if let room = board.connection {
                    ClassroomDesk(board: board, shortcuts: shortcuts, room: room).id(room.base)
                } else {
                    Form {
                    Section {
                        VStack(alignment: .leading, spacing: 9) {
                            Image(systemName: "display")
                                .font(.system(size: 31)).foregroundStyle(.tint)
                            Text(boardString("连接教室")).font(.title.bold())
                            Text(boardString("使用学校账号登录，或在局域网内配对白板。")).font(.subheadline).foregroundStyle(.secondary)
                        }.padding(.vertical, 8)
                    }
                    Section(boardString("连接方式")) {
                        TextField(boardString("HTTPS 服务器地址或局域网白板地址"), text: $board.address)
                            .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                        HStack(spacing: 10) {
                            Button(boardString("默认服务器")) { board.address = BoardControl.defaultServerOrigin }
                                .buttonStyle(BoardPressStyle(.bordered)).controlSize(.small)
                            Button(boardString("更换服务器")) { board.address = "https://" }
                                .buttonStyle(BoardPressStyle(.bordered)).controlSize(.small)
                        }
                        if board.address.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().hasPrefix("https://") {
                            Picker(boardString("账号方式"), selection: $board.registeringTeacher) {
                                Text(boardString("教师登录")).tag(false)
                                Text(boardString("注册教师账号")).tag(true)
                            }.pickerStyle(.segmented)
                            TextField(boardString("教师账号"), text: $board.username).textInputAutocapitalization(.never).autocorrectionDisabled()
                            SecureField(board.registeringTeacher ? boardString("设置密码（至少 10 位）") : boardString("账号密码"), text: $board.password)
                            if board.registeringTeacher {
                                SecureField(boardString("确认密码"), text: $board.confirmPassword)
                                Text(boardString("账号限 1–31 位小写字母、数字或连字符，注册后可在「教师管理台」注册教室。")).font(.caption).foregroundStyle(.secondary)
                            }
                        } else {
                            TextField(boardString("教室名称（可选）"), text: $board.nickname)
                            SecureField(boardString("8 位配对码"), text: $board.pin).keyboardType(.numberPad)
                        }
                        BoardRowButton(board.registeringTeacher && board.address.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().hasPrefix("https://") ? boardString("注册教师账号") : boardString("连接")) { board.pair() }.disabled(board.busy)
                        if let origin = (try? Connection.parse(board.address, pin: ""))?.serverOrigin {
                            serverPages(origin)
                        }
                    }
                        if board.busy { ProgressView(boardString("正在连接")) }
                        if !board.status.isEmpty { Text(board.status) }
                        if shortcuts.destination != nil {
                            Text(boardString("连接教室后继续执行 Siri 指令。")).foregroundStyle(.secondary)
                        }
                    }
                    .boardForm()
                }
            }
            .id(language)
            .boardBar()
            .navigationTitle(board.connection == nil ? boardString("连接教室") : boardString("课堂白板"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) { roomMenu }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button { scanner = true } label: { Label(boardString("扫码连接"),systemImage:"qrcode.viewfinder") }
                        .labelStyle(.iconOnly).frame(minWidth: 44, minHeight: 44)
                        .disabled(board.busy)
                }
            }
            .sheet(isPresented: $showSettings) { BoardSettings(board: board) }
            .sheet(isPresented: $managing) {
                NavigationStack {
                    List {
                        if board.rooms.isEmpty { Text(boardString("本机没有已连接的班级。")) }
                        ForEach(board.rooms, id: \.base) { room in
                            NavigationLink { RoomEditor(board: board, room: room) } label: {
                                VStack(alignment: .leading) {
                                    Text(room.label)
                                    Text(room.base.absoluteString).font(.caption).foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                    .boardForm()
                    .boardBar()
                    .navigationTitle(boardString("管理班级"))
                    .toolbar { ToolbarItem(placement: .confirmationAction) { Button(boardString("完成")) { managing = false } } }
                }
            }
            .sheet(isPresented: $scanner) {
                NavigationStack {
                    CameraScanner { result in scanner = false; board.scanned(result) }
                        .boardBar()
                        .navigationTitle(boardString("对准白板二维码")).navigationBarTitleDisplayMode(.inline)
                        .toolbar { ToolbarItem(placement: .cancellationAction) { Button(boardString("取消")) { scanner = false } } }
                }
            }

        }
        // 主界面随班级重建，消息页挂在稳定的外层，切班不触发关闭。
        .sheet(isPresented: $board.inboxPresented, onDismiss: { board.inboxDirectRoom = nil }) {
            if let direct = board.inboxDirectRoom {
                NativeInbox(board: board, initialRoom: direct, noticeClose: {
                    board.inboxPresented = false
                    board.inboxDirectRoom = nil
                }, directOnly: true)
            } else if let room = board.connection {
                NativeInbox(board: board, initialRoom: room)
            }
        }
        .task(id: shortcuts.destination) { handleShortcut(shortcuts.destination) }
        .alert(boardString("确认发送文字消息"), isPresented: $confirmShortcutSend, presenting: shortcutMessage) { notice in
            Button(boardString("发送并朗读")) {
                shortcutMessage = nil
                board.sendShortcutText(notice.text, to: notice.room, read: true)
            }
            .keyboardShortcut(.defaultAction)
            Button(boardString("仅发送文字")) {
                shortcutMessage = nil
                board.sendShortcutText(notice.text, to: notice.room, read: false)
            }
            Button(boardString("取消"), role: .cancel) { shortcutMessage = nil }
        } message: { notice in
            Text("\(notice.room.label)\n\n\(notice.text)")
        }
        .task(id: inboxPollingID) { await watchInbox() }
        .task(id: inboxRooms.count) {
            if phase == .active && !inboxRooms.isEmpty {
                await BoardBackgroundRefresh.shared.requestAuthorizationIfNeeded(hasSchoolRooms: true)
            }
        }
        .onChange(of: phase) { newPhase in
            if newPhase == .background {
                BoardBackgroundRefresh.shared.scheduleIfNeeded(hasSchoolRooms: !inboxRooms.isEmpty)
            } else if newPhase == .active {
                Task {
                    await board.syncAllAuthorizedRooms()
                    await BoardBackgroundRefresh.shared.requestAuthorizationIfNeeded(hasSchoolRooms: !inboxRooms.isEmpty)
                }
            }
        }
    }

    private var inboxRooms: [Connection] {
        board.rooms.filter { $0.roomId != nil && !$0.token.isEmpty }
    }

    private var inboxPollingID: [String] {
        phase == .active && !board.inboxPresented && !board.inboxNoticeVisible ? inboxRooms.flatMap { [$0.base.absoluteString, $0.token, $0.label] } : []
    }

    // 前台按学校会话汇总最新序号，再按班级补取。弹窗未显示时保留旧进度，下一轮仍可提示。
    private func watchInbox() async {
        let rooms = inboxRooms
        guard phase == .active, !board.inboxPresented, !board.inboxNoticeVisible, !rooms.isEmpty else { return }
        let defaults = UserDefaults.standard
        let groups = Dictionary(grouping: rooms) { [$0.serverOrigin?.absoluteString ?? "", $0.token] }
        while !Task.isCancelled {
            var messages: [InboxEntry] = []
            var cursors: [String: Int64] = [:]
            for group in groups.values {
                guard !Task.isCancelled, let source = group.first else { return }
                let heads: [String: Int64]?
                do { heads = try await board.inboxHeads(for: source) }
                catch { continue }
                // 汇总结果中出现新授权教室时立即增量拉取，无需退出重登。
                if let heads, board.hasNewAuthorizedRooms(in: heads, for: source) {
                    await board.syncNewAuthorizedRooms(for: source)
                }
                for room in group {
                    guard !Task.isCancelled else { return }
                    let key = room.inboxKey
                    let previous = defaults.string(forKey: key).flatMap { Int64($0) }
                    if let heads {
                        guard let id = room.roomId, let head = heads[id], head != previous else { continue }
                        guard let previous, head > previous else {
                            defaults.set(String(head), forKey: key)
                            continue
                        }
                    }
                    guard let entries = try? await board.inboxEntries(for: room, after: previous ?? 0), !Task.isCancelled else { continue }
                    let latest = entries.map(\.id).max() ?? 0
                    guard let previous, latest > previous else {
                        if latest != previous { defaults.set(String(latest), forKey: key) }
                        continue
                    }
                    cursors[key] = latest
                    messages += entries.reversed().filter { $0.id > previous }
                }
                // 同步检查教师之间的私聊新消息。
                if let dHeads = try? await board.dmHeads(for: source), !Task.isCancelled {
                    for item in dHeads {
                        let dKey = TeacherDMPeer.cursorKey(origin: source.serverOrigin, token: source.token, peerID: item.peerID)
                        let prev = defaults.string(forKey: dKey).flatMap { Int64($0) }
                        guard let prev, item.latestInSeq > prev else {
                            if prev != item.latestInSeq { defaults.set(String(item.latestInSeq), forKey: dKey) }
                            continue
                        }
                        if let hist = try? await board.dmHistory(for: source, peerID: item.peerID), !Task.isCancelled {
                            let incoming = hist.reversed().filter { !$0.outgoing && $0.id > prev }
                            if !incoming.isEmpty, !board.inboxPresented, !board.inboxNoticeVisible,
                               presentDMPopup(source: source, peerID: item.peerID, peerName: item.name, messages: incoming) {
                                defaults.set(String(item.latestInSeq), forKey: dKey)
                            }
                        }
                    }
                }
                // 同步检查白板上线/下线状态通知，前台开启时通过系统横幅提示。
                if let origin = source.serverOrigin,
                   let notifyOn = try? await board.bootNotifySettings(source, command: "status"),
                   !Task.isCancelled {
                    if let events = try? await board.boardStatusEvents(source), !Task.isCancelled {
                        let sKey = "board.status.seq." + origin.absoluteString + "|" + String(source.token.prefix(8))
                        let latest = events.map(\.id).max() ?? 0
                        let prev = defaults.string(forKey: sKey).flatMap { Int64($0) }
                        if prev == nil {
                            defaults.set(String(latest), forKey: sKey)
                        } else if let prev, latest > prev {
                            if notifyOn {
                                let fresh = events.filter { $0.id > prev }.sorted { $0.id < $1.id }
                                await BoardBackgroundRefresh.postBoardStatusNotifications(fresh, originKey: origin.absoluteString)
                            }
                            defaults.set(String(latest), forKey: sKey)
                        }
                    }
                }
            }
            guard !Task.isCancelled else { return }
            if !board.inboxPresented, !board.inboxNoticeVisible, !messages.isEmpty, presentInboxPopup(messages) {
                for (key, cursor) in cursors { defaults.set(String(cursor), forKey: key) }
            }
            do { try await Task.sleep(nanoseconds: 5_000_000_000) } catch { return }
        }
    }

    private func presentDMPopup(source: Connection, peerID: String, peerName: String, messages: [TeacherDMMessage]) -> Bool {
        let scene = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
            .first { $0.activationState == .foregroundActive }
        guard let root = scene?.windows.first(where: \.isKeyWindow)?.rootViewController else { return false }
        var presenter = root
        while let presented = presenter.presentedViewController {
            if presented is UIHostingController<InboxNotice> || presented is UIHostingController<TeacherDMNotice> { return false }
            presenter = presented
        }
        guard !(presenter is UIAlertController), !presenter.isBeingPresented, !presenter.isBeingDismissed,
              presenter.viewIfLoaded?.window != nil else { return false }
        let popup = UIHostingController(rootView: TeacherDMNotice(board: board, source: source, peerID: peerID, peerName: peerName, messages: messages) { [weak presenter] in
            presenter?.dismiss(animated: !UIAccessibility.isReduceMotionEnabled)
        })
        popup.overrideUserInterfaceStyle = appearance == "dark" ? .dark : appearance == "light" ? .light : .unspecified
        popup.modalPresentationStyle = .pageSheet
        popup.sheetPresentationController?.detents = [.medium(), .large()]
        popup.sheetPresentationController?.prefersGrabberVisible = true
        presenter.present(popup, animated: !UIAccessibility.isReduceMotionEnabled)
        return true
    }

    // 多个班级可以共用一次弹窗。具体回复目标来自消息本身，不能使用当前首页教室。
    private func presentInboxPopup(_ messages: [InboxEntry]) -> Bool {
        let scene = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
            .first { $0.activationState == .foregroundActive }
        guard let root = scene?.windows.first(where: \.isKeyWindow)?.rootViewController else { return false }
        var presenter = root
        // 弹窗内打开班级、预览附件或确认删除时，整个展示链只允许一个消息入口。
        while let presented = presenter.presentedViewController {
            if presented is UIHostingController<InboxNotice> || presented is UIHostingController<TeacherDMNotice> { return false }
            presenter = presented
        }
        guard !(presenter is UIAlertController), !presenter.isBeingPresented, !presenter.isBeingDismissed,
              presenter.viewIfLoaded?.window != nil else { return false }
        guard let first = messages.first else { return false }
        let sameRoom = messages.allSatisfy { $0.source.base == first.source.base }
        let title = sameRoom ? boardString("%@ · 新白板消息", first.roomLabel) : boardString("多个班级有新白板消息")
        let popup = UIHostingController(rootView: InboxNotice(board: board, title: title, messages: messages) { [weak presenter] in
            presenter?.dismiss(animated: !UIAccessibility.isReduceMotionEnabled)
        })
        popup.overrideUserInterfaceStyle = appearance == "dark" ? .dark : appearance == "light" ? .light : .unspecified
        popup.modalPresentationStyle = .pageSheet
        popup.sheetPresentationController?.detents = [.medium(), .large()]
        popup.sheetPresentationController?.prefersGrabberVisible = true
        presenter.present(popup, animated: !UIAccessibility.isReduceMotionEnabled)
        return true
    }

    // 控制端只提供教师管理台（/teacher）入口，不暴露服务器管理后台（/admin）。
    private func serverPages(_ origin: URL) -> some View {
        Link(destination: origin.appendingPathComponent("teacher")) {
            Label(boardString("教师管理台"), systemImage: "person.crop.rectangle")
        }
    }

    private var roomMenu: some View {
        Menu {
            ForEach(board.rooms,id:\.base) { room in
                Button {
                    if board.connection?.base != room.base { board.choose(room) }
                } label: {
                    if board.connection?.base == room.base { Label(room.label,systemImage:"checkmark") }
                    else { Text(room.label) }
                }
            }
            Divider()
            if let origin = board.schoolOrigin ?? board.connection?.serverOrigin {
                serverPages(origin)
            }
            Button { showSettings = true } label: { Label(boardString("设置"), systemImage: "gearshape") }
        } label: {
            if textSize >= .xxLarge {
                Image(systemName: "arrow.left.arrow.right").frame(minWidth: 44, minHeight: 44)
                    .accessibilityLabel(boardString("切换班级"))
            } else {
                Label(boardString("切换班级"), systemImage: "arrow.left.arrow.right")
                    .labelStyle(.titleAndIcon).frame(minHeight: 44)
            }
        }
        .disabled(board.busy)
    }
}

@MainActor private struct ClassroomDesk: View {
    @Environment(\.boardFamily) private var boardFamily
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.dynamicTypeSize) private var textSize
    @Environment(\.verticalSizeClass) private var verticalSize
    @ObservedObject var board: BoardControl
    @ObservedObject var shortcuts: ShortcutNavigation
    @StateObject private var listening = BoardListening()
    @Environment(\.scenePhase) private var phase
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    let room: Connection
    @AppStorage("teacher.desk.tab") private var tab = 0
    @State private var taskDraft = ""
    @AppStorage("teacher.desk.pane") private var pane = 0
    @AppStorage("teacher.desk.hold") private var hold = 0
    @AppStorage("teacher.desk.customHoldSec") private var customHoldSec = 60
    @AppStorage("teacher.desk.ask") private var ask = false
    @AppStorage("teacher.desk.speak") private var speak = true
    @AppStorage("teacher.desk.firstChoice") private var firstChoice = "已收到"
    @AppStorage("teacher.desk.secondChoice") private var secondChoice = "需要讲解"
    @AppStorage("teacher.desk.count") private var count = 0
    @State private var feedback = boardString("正在读取回应…")
    @State private var feedbackKey = ""
    @State private var dismissedFeedback: String?
    @State private var viewport = false
    @State private var group = false
    @State private var photo: Data?
    @State private var sound: Data?
    @State private var recordings: [VoiceClip] = []
    @State private var selectedRecording: UUID?
    @State private var remoteControl = false
    @State private var penMode = false
    @State private var penColorIdx = 0
    @State private var penWidthIdx = 1
    @State private var clickMode: UInt8 = 76
    @StateObject private var inputChannel = BoardInputChannel()
    @State private var showRemoteText = false
    @State private var showCallSheet = false
    @StateObject private var noticeDictation = TeacherDictation()
    @AppStorage("teacher.desk.inlineTools") private var inlineTools = true
    private enum NoticeField: Hashable { case message, firstChoice, secondChoice }
    @FocusState private var noticeFocus: NoticeField?

    private func sendBoardRemote(_ data: Data) {
        guard room.base.scheme == "https", remoteControl || penMode else { return }
        inputChannel.send(data, board: board, room: room) { remoteControl = false; penMode = false }
    }

    private var roomHeading: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(room.label).font(BoardTypography.title)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityAddTraits(.isHeader)
            RoomPresence(room: room, board: board, feedback: $feedback, feedbackKey: $feedbackKey)
                .foregroundStyle(.secondary)
        }
    }

    private func quickAction(_ title: String, icon: String, primary: Bool = false,
                             fullWidth: Bool = false, disabled: Bool = false, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Label(title, systemImage: icon)
                .font(.subheadline.weight(.semibold))
                .lineLimit(1).minimumScaleFactor(0.85)
                .frame(maxWidth: fullWidth ? .infinity : nil, alignment: fullWidth ? .leading : .center)
        }
        .buttonStyle(BoardPressStyle(primary ? .prominent : .bordered))
        .tint(primary ? boardFamily.action : boardFamily.tint(colorScheme))
        .disabled(disabled)
    }

    private func openInbox() {
        noticeFocus = nil
        board.inboxPresented = true
    }

    private func openCall() {
        noticeFocus = nil
        listening.stop()
        showCallSheet = true
    }

    private func previewButton(fullWidth: Bool = false) -> some View {
        quickAction(boardString("看白板"), icon: "display", primary: true, fullWidth: fullWidth,
                    disabled: board.busy, action: preview)
    }

    @ViewBuilder private func roomTools(fullWidth: Bool = false) -> some View {
        if room.roomId != nil {
            quickAction(boardString("白板消息"), icon: "tray", fullWidth: fullWidth, action: openInbox)
            quickAction(boardString("实时通话"), icon: "video", fullWidth: fullWidth, disabled: board.busy, action: openCall)
        }
    }

    private var stackedRoomActions: some View {
        VStack(spacing: 8) {
            previewButton(fullWidth: true)
            if room.roomId != nil {
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 8) { roomTools() }.fixedSize(horizontal: true, vertical: false)
                    VStack(spacing: 8) { roomTools(fullWidth: true) }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    private var roomActions: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 8) { previewButton(); roomTools() }.fixedSize(horizontal: true, vertical: false)
            stackedRoomActions
        }
    }

    private func deskSurface(radius: CGFloat, emphasized: Bool = false) -> some View {
        BoardGlassSurface(radius: radius, accented: emphasized)
    }

    private var classroomHeader: some View {
        Group {
            if verticalSize == .compact {
                HStack(spacing: 10) {
                    Text(room.label).font(BoardTypography.headline).lineLimit(2).accessibilityAddTraits(.isHeader)
                    Spacer(minLength: 0)
                    Button(action: preview) {
                        Label(boardString("看白板"), systemImage: "display").labelStyle(.iconOnly)
                    }.buttonStyle(BoardPressStyle(.prominent)).tint(boardFamily.action).disabled(board.busy)
                    if room.roomId != nil {
                        Button(action: openInbox) {
                            Label(boardString("白板消息"), systemImage: "tray").labelStyle(.iconOnly)
                        }.buttonStyle(BoardPressStyle(.bordered))
                        Button(action: openCall) {
                            Label(boardString("实时通话"), systemImage: "video").labelStyle(.iconOnly)
                        }.buttonStyle(BoardPressStyle(.bordered)).disabled(board.busy)
                    }
                }
            } else {
                VStack(alignment: .leading, spacing: textSize.isAccessibilitySize ? 10 : 6) {
                    roomHeading
                    if textSize.isAccessibilitySize { stackedRoomActions } else { roomActions }
                }
            }
        }
        // 压缩顶部卡片上下边缘，不缩短班级操作按钮的点击范围。
        .padding(.horizontal, verticalSize == .compact ? 8 : 12)
        .padding(.vertical, verticalSize == .compact ? 4 : 6)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background { deskSurface(radius: 20, emphasized: true) }
        .shadow(color: boardFamily.highlight.opacity(reduceTransparency ? 0 : 0.08), radius: 8, x: 0, y: 3)
        .padding(.horizontal, 8).padding(.vertical, 2)
        .contentShape(Rectangle())
        .onTapGesture {
            noticeFocus = nil
            UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            classroomHeader
            if board.busy || !board.status.isEmpty {
                HStack(spacing:8) {
                    if board.busy { ProgressView().controlSize(.small) }
                    Text(board.busy ? boardString("正在联系白板…") : board.status)
                        .font(.footnote).foregroundStyle((board.busy ? BoardNoticeTone.progress : board.statusTone).color(colorScheme))
                        .fixedSize(horizontal:false,vertical:true)
                }.padding(.horizontal,16).padding(.vertical,4).frame(maxWidth:.infinity,alignment:.leading)
                    .background(Color(uiColor:.systemGroupedBackground))
            }
            TabView(selection:$tab) {
                notice.modifier(ClassroomTabEntrance(selection: $tab, index: 0))
                    .tabItem { Label(boardString("文字"),systemImage:"text.bubble.fill") }.tag(0)
                boardScreen.modifier(ClassroomTabEntrance(selection: $tab, index: 1))
                    .tabItem { Label(boardString("白板画面"),systemImage:"display") }.tag(1)
                MediaPanel(board:board,room:room,photo:$photo,sound:$sound,recordings:$recordings,
                           selectedRecording:$selectedRecording)
                    .modifier(ClassroomTabEntrance(selection: $tab, index: 2))
                    .tabItem { Label(boardString("媒体"),systemImage:"photo.on.rectangle") }.tag(2)
                Form { NativePlanner(board:board,room:room,photo:photo,sound:sound,pane:$pane,message:$taskDraft) }
                    .boardForm()
                    .modifier(ClassroomTabEntrance(selection: $tab, index: 3))
                    .tabItem { Label(boardString("课堂"),systemImage:"slider.horizontal.3") }.tag(3)
            }
        }
        .background { BoardBackdrop() }
        .task(id: shortcuts.destination) {
            guard let destination = shortcuts.destination else { return }
            switch destination {
            case .inbox:
                shortcuts.destination = nil
                noticeFocus = nil
                guard room.roomId != nil else {
                    board.status = boardString("打开白板消息需要连接学校教室。")
                    return
                }
                if !viewport && !showCallSheet && !group { board.inboxDirectRoom = nil; openInbox() }
                else { board.status = boardString("请先关闭当前窗口，再打开白板消息。") }
            case .inboxRoom(let baseStr):
                shortcuts.destination = nil
                noticeFocus = nil
                guard room.roomId != nil else {
                    board.status = boardString("打开白板消息需要连接学校教室。")
                    return
                }
                if !viewport && !showCallSheet && !group {
                    board.inboxDirectRoom = board.rooms.first(where: { $0.base.absoluteString == baseStr }) ?? room
                    openInbox()
                } else {
                    board.status = boardString("请先关闭当前窗口，再打开白板消息。")
                }
            case .boardPreview:
                shortcuts.destination = nil
                noticeFocus = nil
                tab = 1
            case .sharedImage(let url):
                shortcuts.destination = nil
                noticeFocus = nil
                UserDefaults.standard.set(0, forKey: "teacher.media.page")
                tab = 2
                defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
                do {
                    guard let src = CGImageSourceCreateWithURL(url as CFURL, nil) else {
                        throw BoardError(boardString("无法读取图片。"))
                    }
                    photo = try MediaFile.jpeg(src)
                    board.status = boardString("已导入分享的图片，可旋转后发送。")
                } catch {
                    board.status = error.localizedDescription
                }
            case .sharedAudio(let url):
                shortcuts.destination = nil
                noticeFocus = nil
                UserDefaults.standard.set(1, forKey: "teacher.media.page")
                tab = 2
                defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
                do {
                    sound = try MediaFile.wave(url)
                    board.status = boardString("已导入分享的音频，可试听或发送。")
                } catch {
                    board.status = error.localizedDescription
                }
            case .sharedFile(let url):
                shortcuts.destination = nil
                noticeFocus = nil
                UserDefaults.standard.set(2, forKey: "teacher.media.page")
                tab = 2
                SharedIncomingItem.shared.replaceStagedFile(with: url)
                board.status = boardString("已接收分享文件，请确认教室后发送。")
            default: break
            }
        }
        .onChange(of: tab) { activeTab in
            noticeFocus = nil
            if activeTab != 1 { resetPreview() }
        }
        .onChange(of: remoteControl) { enabled in
            if !enabled { inputChannel.stop() }
        }
        .onChange(of: penMode) { enabled in
            if !enabled { inputChannel.stop() }
        }
        .onChange(of: phase) { if $0 == .background { remoteControl = false; penMode = false; listening.stop() } }
        .onDisappear {
            if !viewport { inputChannel.stop(); remoteControl = false; penMode = false; listening.stop() }
        }
        .onReceive(NotificationCenter.default.publisher(for: AVAudioSession.interruptionNotification)) { notification in
            if notification.userInfo?[AVAudioSessionInterruptionTypeKey] as? UInt == AVAudioSession.InterruptionType.began.rawValue {
                listening.stop()
            }
        }
        .fullScreenCover(isPresented: $viewport, onDismiss: {
            if tab != 1 { resetPreview() }
        }) {
            BoardViewport(board: board, listening: listening, room: room, remoteControl: $remoteControl,
                          penMode: $penMode, penColorIdx: $penColorIdx, penWidthIdx: $penWidthIdx,
                          clickMode: $clickMode, remoteStatus: $inputChannel.status, sendRemote: sendBoardRemote,
                          scrollTarget: { inputChannel.scrollTarget() },
                          onViewportChange: { inputChannel.updateViewport($0) })
        }
        .fullScreenCover(isPresented:$showCallSheet) { NativeCallSheet(room:room) }
        .sheet(isPresented:$group) { GroupPanel(board:board) }
        .sheet(isPresented: $showRemoteText) {
            BoardRemoteEditor(send: sendBoardRemote).presentationDetents([.medium, .large])
        }
    }

    private var boardActions: some View {
        HStack(spacing: 8) {
            if room.base.scheme == "https" {
                Button {
                    remoteControl.toggle()
                    if remoteControl { penMode = false; inlineTools = true }
                    inputChannel.status = ""
                } label: {
                    BoardToolLabel(title: remoteControl ? boardString("切回浏览") : boardString("操控白板"), icon: "cursorarrow")
                }
                .buttonStyle(BoardPressStyle(.bordered))
                .tint(remoteControl ? boardFamily.tint(colorScheme) : Color.primary)
                .accessibilityValue(remoteControl ? boardString("开") : boardString("关"))
                Button {
                    penMode.toggle()
                    if penMode { remoteControl = false; inlineTools = true }
                    inputChannel.status = ""
                } label: {
                    BoardToolLabel(title: penMode ? boardString("退出画笔") : boardString("画笔"), icon: "pencil.tip")
                }
                .buttonStyle(BoardPressStyle(.bordered))
                .tint(penMode ? Color.orange : Color.primary)
                .accessibilityValue(penMode ? boardString("开") : boardString("关"))
            }
            if remoteControl || penMode {
                Button { inlineTools.toggle() } label: {
                    Label(inlineTools ? boardString("隐藏工具栏") : boardString("显示工具栏"), systemImage: "slider.horizontal.3")
                        .labelStyle(.iconOnly)
                        .frame(width: 20)
                }
                .buttonStyle(BoardPressStyle(.bordered))
            }
            Button(action: preview) {
                BoardToolLabel(title: boardString("全屏"), icon: "arrow.up.left.and.arrow.down.right")
            }
            .buttonStyle(BoardPressStyle(.prominent)).tint(boardFamily.action)
            Menu {
                Button(boardString("退出展示"), role: .destructive) { board.stop() }
            } label: {
                Label(boardString("更多"), systemImage: "ellipsis.circle").labelStyle(.iconOnly)
                    .frame(width: 44, height: 44)
                    .background(.primary.opacity(0.08), in: RoundedRectangle(cornerRadius: 14))
                    .contentShape(Rectangle())
            }
        }
        .controlSize(.small)
        .disabled(board.busy)
    }

    private var inlineDeck: AnyView? {
        guard inlineTools else { return nil }
        if penMode { return AnyView(PenDeckBar(colorIdx: $penColorIdx, widthIdx: $penWidthIdx, send: sendBoardRemote)) }
        if remoteControl {
            return AnyView(RemoteDeckBar(clickMode: $clickMode, send: sendBoardRemote,
                                         scrollTarget: { inputChannel.scrollTarget() },
                                         onText: { showRemoteText = true }))
        }
        return nil
    }

    private var boardScreen: some View {
        // 横屏合并成一行，为白板保留高度。只改变布局，不重建监听和遥控会话。
        let controls = verticalSize == .compact
            ? AnyLayout(HStackLayout(spacing: 5))
            : AnyLayout(VStackLayout(spacing: 5))
        return VStack(spacing: 5) {
            ZStack {
                Color.black
                if tab == 1 && !viewport && !showCallSheet {
                    HDCanvas(board: board, room: room, localViewport: true, remoteControl: remoteControl,
                             penMode: penMode, penColorIdx: penColorIdx, penWidthIdx: penWidthIdx,
                             clickMode: clickMode, onRemoteSend: sendBoardRemote,
                             onViewportChange: { inputChannel.updateViewport($0) },
                             inputStatus: inputChannel.status, toolDeck: inlineDeck)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .clipShape(RoundedRectangle(cornerRadius: 20))
            .padding(.horizontal, 8).padding(.top, 3)
            VStack(spacing: 4) {
                controls {
                    if room.base.scheme == "https" {
                        BoardListeningControls(listening: listening, board: board, room: room, expanded: true)
                    }
                    boardActions
                }
                .font(.subheadline.weight(.medium))
                if !listening.status.isEmpty {
                    Text(listening.status).font(.footnote).foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .padding(.horizontal, 6).padding(.vertical, 4)
            .background { deskSurface(radius: 18) }
            // 底部由系统标签栏保留主屏手势区域，卡片不再重复留出大间距。
            .padding(.horizontal, 8).padding(.bottom, 3)
        }
        .background { BoardBackdrop() }
    }

    private var plain: Bool { hold == 0 && !ask }
    private var valid: Bool {
        let value = board.text.trimmingCharacters(in:.whitespacesAndNewlines)
        return !value.isEmpty && value.utf16.count <= 600 && value.components(separatedBy:"\n").count <= 16
    }
    private func sendNotice() {
        noticeFocus = nil
        if plain { board.send(read:speak,count:speak ? count : 0) }
        else { board.quickNotice(hold,ask,speak,firstChoice,secondChoice,customHoldSec) }
    }

    private var noticeActions: some View {
        HStack(spacing: 10) {
            Button {
                noticeFocus = nil
                noticeDictation.toggle { board.text = TeacherDictation.appended($0, to: board.text, limit: 600) }
            } label: {
                Label(noticeDictation.listening ? boardString("结束听写") : boardString("语音转文字"), systemImage: "mic")
                    .lineLimit(1).minimumScaleFactor(0.85)
                    .frame(minHeight: 44)
            }.buttonStyle(BoardPressStyle(.plain)).foregroundStyle(.tint)
            Spacer(minLength: 0)
            Toggle(isOn: $ask) {
                Text(boardString("请学生回应")).lineLimit(1).minimumScaleFactor(0.85)
            }.fixedSize()
        }.font(.subheadline).disabled(board.busy)
    }

    private var feedbackSection: some View {
        Section {
            HStack {
                Label(boardString("课堂反馈"), systemImage: "bubble.left.and.bubble.right")
                    .font(.subheadline.weight(.semibold)).foregroundStyle(.tint)
                Spacer()
                Button(role: .destructive) {
                    dismissedFeedback = feedbackKey
                    if board.status == boardString("收到白板反馈") { board.status = "" }
                } label: {
                    Label(boardString("清除反馈"), systemImage: "trash").font(.caption)
                        .frame(minHeight: 44)
                }.buttonStyle(BoardPressStyle(.plain))
                    .disabled(feedback.isEmpty || feedbackKey.isEmpty || dismissedFeedback == feedbackKey || feedback == "暂无课堂反馈" || feedback == boardString("暂无课堂反馈"))
            }
            if !feedback.isEmpty && dismissedFeedback != feedbackKey {
                Text(feedback).font(.callout).fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var notice: some View {
        Form {
            Section {
                InlineBoard(board: board, room: room,
                            active: tab == 0 && !viewport && !showCallSheet && !board.inboxPresented && !group)
                TextField(boardString("输入课堂通知，可换行"),text:$board.text,axis:.vertical)
                    .lineLimit(3...8).focused($noticeFocus, equals: .message).accessibilityLabel(boardString("通知正文"))
                noticeActions
                if ask {
                    TextField(boardString("选项一"),text:$firstChoice)
                        .focused($noticeFocus, equals: .firstChoice)
                    TextField(boardString("选项二（可选）"),text:$secondChoice)
                        .focused($noticeFocus, equals: .secondChoice)
                }
                if !noticeDictation.status.isEmpty { Text(noticeDictation.status).font(.footnote) }
                HStack {
                    Text(board.text.components(separatedBy:"\n").count > 16 ? boardString("最多 16 行") : boardString("通知内容"))
                    Spacer()
                    Text("\(board.text.utf16.count) / 600").monospacedDigit()
                    Button(role: .destructive) { board.text = "" } label: {
                        Label(boardString("清空文字"), systemImage: "trash")
                    }
                    .buttonStyle(BoardPressStyle(.plain))
                    .disabled(board.text.isEmpty || board.busy)
                }.font(.caption).foregroundStyle(.secondary)
            }
            feedbackSection
            Section(boardString("展示与朗读")) {
                Picker(boardString("展示时长"),selection:$hold) {
                    ForEach(0..<6,id:\.self) { index in
                        Text([boardString("手动结束"),boardString("10 秒"),boardString("30 秒"),boardString("1 分钟"),boardString("3 分钟"),boardString("自定义")][index]).tag(index)
                    }
                }
                if hold == 5 {
                    let total = min(86400, max(1, customHoldSec))
                    let ch = total / 3600
                    let cm = (total % 3600) / 60
                    let cs = total % 60
                    // 三列原生滚轮选择时/分/秒（1 秒至 24 小时），选满 24 小时锁定分、秒为 0。
                    HStack(spacing: 0) {
                        Picker(boardString("时"), selection: Binding(
                            get: { ch },
                            set: { v in
                                let nh = min(24, max(0, v))
                                customHoldSec = nh >= 24 ? 86400 : max(1, nh * 3600 + cm * 60 + cs)
                            }
                        )) {
                            ForEach(0...24, id: \.self) { h in
                                Text("\(h) \(boardString("时"))").monospacedDigit().tag(h)
                            }
                        }
                        .pickerStyle(.wheel)
                        .frame(maxWidth: .infinity)
                        .clipped()

                        Picker(boardString("分"), selection: Binding(
                            get: { cm },
                            set: { v in
                                let nm = ch >= 24 ? 0 : min(59, max(0, v))
                                customHoldSec = ch >= 24 ? 86400 : max(1, ch * 3600 + nm * 60 + cs)
                            }
                        )) {
                            ForEach(0...59, id: \.self) { m in
                                Text("\(m) \(boardString("分"))").monospacedDigit().tag(m)
                            }
                        }
                        .pickerStyle(.wheel)
                        .frame(maxWidth: .infinity)
                        .clipped()
                        .disabled(ch >= 24)
                        .opacity(ch >= 24 ? 0.38 : 1)

                        Picker(boardString("秒"), selection: Binding(
                            get: { cs },
                            set: { v in
                                let ns = ch >= 24 ? 0 : min(59, max(0, v))
                                customHoldSec = ch >= 24 ? 86400 : max(1, ch * 3600 + cm * 60 + ns)
                            }
                        )) {
                            ForEach(0...59, id: \.self) { s in
                                Text("\(s) \(boardString("秒"))").monospacedDigit().tag(s)
                            }
                        }
                        .pickerStyle(.wheel)
                        .frame(maxWidth: .infinity)
                        .clipped()
                        .disabled(ch >= 24)
                        .opacity(ch >= 24 ? 0.38 : 1)
                    }
                    .frame(height: 140)
                }
                Toggle(boardString("同时朗读"),isOn:$speak)
                if speak && plain { ReadCountPicker(count:$count) }
                if plain && room.base.scheme == "https" { ExpiryPicker(value:$board.expiry) }
            }
            textTools
        }
        .boardForm()
        .scrollDismissesKeyboard(.interactively)
        .onDisappear { noticeDictation.cancel() }
        .onChange(of: phase) { if $0 == .background { noticeDictation.cancel() } }
        .onChange(of: ask) { enabled in
            if !enabled && (noticeFocus == .firstChoice || noticeFocus == .secondChoice) {
                noticeFocus = nil
            }
        }
        .safeAreaInset(edge: .bottom, spacing: 0) {
            HStack(spacing: 10) {
                if noticeFocus != nil {
                    Button { noticeFocus = nil } label: {
                        Image(systemName: "keyboard.chevron.compact.down")
                            .font(.title3)
                            .frame(minWidth: 44, minHeight: 36)
                    }
                    .buttonStyle(BoardPressStyle(.bordered))
                    .accessibilityLabel(boardString("收起键盘"))
                }
                Button(action: sendNotice) {
                    Label(plain && room.base.scheme == "https" && board.expiry > 0 ? boardString("加入投递队列") : boardString("发送到当前班级"), systemImage: "paperplane.fill")
                        .font(BoardTypography.headline)
                        .lineLimit(1).minimumScaleFactor(0.85)
                        .frame(maxWidth: .infinity, minHeight: 36)
                }
                .buttonStyle(BoardPressStyle(.prominent)).tint(boardFamily.action)
                .disabled(!valid || board.busy || noticeDictation.listening)
                StopDisplayButton {
                    noticeFocus = nil
                    board.stop()
                }.disabled(board.busy)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 6)
            .background { BoardActionBar() }
        }
    }
    private func preview() {
        noticeFocus = nil
        viewport = true
    }

    private func resetPreview() {
        inputChannel.stop()
        inputChannel.resetPointer()
        penMode = false
        remoteControl = false
        clickMode = 76
        inputChannel.status = ""
        listening.stop()
    }
    private var textTools: some View {
        Section(boardString("文字工具")) {
            LocalShelf(kind:boardString("文字"),current:{ Data(board.text.utf8) },choose:{ board.text=String(decoding:$0,as:UTF8.self) })
            BoardRowButton(boardString("字体、音量与音色")) { pane = 0;tab = 3 }
            BoardRowButton(boardString("用这段文字安排任务")) { taskDraft = board.text;pane = 1;tab = 3 }
            if board.rooms.count > 1 { BoardRowButton(boardString("多班级发送")) { noticeFocus=nil;group=true } }
            DisclosureGroup(boardString("更多播报方式")) {
                BoardRowButton(boardString("保留当前画面并朗读")) { noticeFocus=nil;board.send(read:true,scene:"T0") }
                BoardRowButton(boardString("插播朗读，结束后恢复")) { noticeFocus=nil;board.send(read:true,scene:"I") }
            }
        }.disabled(board.busy)
    }
}

@MainActor private struct RoomEditor: View {
    @ObservedObject var board: BoardControl
    let room: Connection
    @State private var name: String
    @State private var boardPassword = ""
    @State private var confirming = false
    @State private var working = false
    @State private var error = ""
    @State private var notice = ""
    @Environment(\.dismiss) private var dismiss

    init(board: BoardControl, room: Connection) {
        self.board = board
        self.room = room
        _name = State(initialValue: room.label)
    }

    private var owned: Bool { board.isOwnedSchoolRoom(room) }

    var body: some View {
        Form {
            Section(owned ? boardString("教室名称（同步到服务端）") : boardString("本机班级名称")) {
                TextField(boardString("班级名称"), text: $name)
                Text(room.base.absoluteString).font(.caption).foregroundStyle(.secondary)
                BoardRowButton(owned ? boardString("保存并同步名称") : boardString("保存名称")) {
                    guard !working else { return }
                    working = true; error = ""; notice = ""
                    Task {
                        defer { working = false }
                        do { try await board.renameRoomSync(room, to: name); dismiss() }
                        catch { self.error = (error as? BoardError)?.message ?? error.localizedDescription }
                    }
                }.disabled(working)
            }
            if owned {
                Section(boardString("白板登录密码（同步到服务端）")) {
                    SecureField(boardString("新白板登录密码（至少 10 位）"), text: $boardPassword)
                    BoardRowButton(boardString("重置白板登录密码")) {
                        guard !working else { return }
                        working = true; error = ""; notice = ""
                        let pw = boardPassword
                        Task {
                            defer { working = false }
                            do {
                                try await board.resetBoardPassword(for: room, password: pw)
                                boardPassword = ""
                                notice = boardString("白板登录密码已重置，旧白板需使用新密码重新登录。")
                            } catch {
                                self.error = (error as? BoardError)?.message ?? error.localizedDescription
                            }
                        }
                    }.disabled(working)
                }
            }
            BoardRowButton(owned ? boardString("删除教室（同步服务端）") : boardString("从本机移除"), role: .destructive) {
                confirming = true
            }.disabled(working)
            if working { ProgressView(boardString("正在同步…")) }
            if !notice.isEmpty { Text(notice).foregroundStyle(.secondary) }
            if !error.isEmpty { Text(error).foregroundStyle(.red) }
        }
        .boardForm()
        .boardBar()
        .navigationTitle(boardString("编辑班级"))
        .alert(owned ? boardString("删除教室“%@”？", room.label) : boardString("从本机移除“%@”？", room.label), isPresented: $confirming) {
            Button(boardString("取消"), role: .cancel) {}
            Button(owned ? boardString("确认删除") : boardString("移除"), role: .destructive) {
                guard !working else { return }
                working = true; error = ""
                Task {
                    defer { working = false }
                    do { try await board.deleteRoomSync(room); dismiss() }
                    catch { self.error = (error as? BoardError)?.message ?? error.localizedDescription }
                }
            }
        } message: {
            Text(owned
                 ? boardString("将从服务端和本机同时删除该教室，并断开其白板连接、清空消息记录。")
                 : boardString("移除后，可扫描该班级二维码或输入完整班级地址重新添加。"))
        }
    }
}

// 可选的 iOS 后台刷新与本地通知（默认关闭，可在「设置 → 通知」开启，与 Bark 实时推送并存）。
@MainActor private final class BoardBackgroundRefresh: NSObject, ObservableObject, UNUserNotificationCenterDelegate {
    static let shared = BoardBackgroundRefresh()
    static let taskIdentifier = "org.classboard.localremote.inbox-refresh"
    // 后台轮询仅共享不可变的偏好键，开关状态仍由主线程管理。
    nonisolated static let enabledKey = "teacher.inbox.backgroundRefresh"

    @Published var isEnabled: Bool {
        didSet { UserDefaults.standard.set(isEnabled, forKey: Self.enabledKey) }
    }
    @Published private(set) var authorizationStatus: UNAuthorizationStatus = .notDetermined
    private var registered = false

    private override init() {
        let saved = UserDefaults.standard.object(forKey: Self.enabledKey) as? Bool
        self.isEnabled = saved ?? false
        super.init()
    }

    func register() {
        guard !registered else { return }
        registered = true
        UNUserNotificationCenter.current().delegate = self
        BGTaskScheduler.shared.register(forTaskWithIdentifier: Self.taskIdentifier, using: nil) { task in
            guard let refreshTask = task as? BGAppRefreshTask else {
                task.setTaskCompleted(success: false)
                return
            }
            Task { await BoardBackgroundRefresh.shared.handleAppRefresh(refreshTask) }
        }
        Task { await refreshAuthorizationStatus() }
    }

    func refreshAuthorizationStatus() async {
        let settings = await UNUserNotificationCenter.current().notificationSettings()
        authorizationStatus = settings.authorizationStatus
    }

    @discardableResult
    func requestAuthorization() async -> Bool {
        let center = UNUserNotificationCenter.current()
        let granted = (try? await center.requestAuthorization(options: [.alert, .sound, .badge])) ?? false
        await refreshAuthorizationStatus()
        return granted
    }

    func requestAuthorizationIfNeeded(hasSchoolRooms: Bool) async {
        await refreshAuthorizationStatus()
        guard isEnabled, hasSchoolRooms, authorizationStatus == .notDetermined else { return }
        _ = await requestAuthorization()
    }

    // 系统只接受最早执行时间，实际唤醒由 iOS 决定。关闭开关或移除学校账号后取消待执行请求。
    func scheduleIfNeeded(hasSchoolRooms: Bool) {
        guard isEnabled, hasSchoolRooms else {
            BGTaskScheduler.shared.cancel(taskRequestWithIdentifier: Self.taskIdentifier)
            return
        }
        let request = BGAppRefreshTaskRequest(identifier: Self.taskIdentifier)
        request.earliestBeginDate = Date(timeIntervalSinceNow: 15 * 60)
        try? BGTaskScheduler.shared.submit(request)
    }

    // 每次唤醒先安排下一轮，再把系统到期信号转交给本轮任务，最终只报告一次完成状态。
    private func handleAppRefresh(_ task: BGAppRefreshTask) async {
        let hasRooms = StoredBoard.load().rooms.contains { $0.roomId != nil && !$0.token.isEmpty }
        scheduleIfNeeded(hasSchoolRooms: hasRooms)
        let fetchTask = Task.detached(priority: .utility) {
            await Self.pollAndNotify()
        }
        task.expirationHandler = { fetchTask.cancel() }
        let ok = await fetchTask.value
        task.setTaskCompleted(success: ok)
    }

    // 后台任务与前台弹窗共用按教室地址保存的提示位置。它不代表白板已读回执，也不影响 Bark 投递。
    private nonisolated static func pollAndNotify() async -> Bool {
        let defaults = UserDefaults.standard
        guard (defaults.object(forKey: enabledKey) as? Bool) ?? false else { return true }
        let rooms = StoredBoard.load().rooms.filter { $0.roomId != nil && !$0.token.isEmpty }
        guard !rooms.isEmpty else { return true }

        let center = UNUserNotificationCenter.current()
        let settings = await center.notificationSettings()
        guard settings.authorizationStatus == .authorized || settings.authorizationStatus == .provisional else {
            return true
        }

        let session = URLSession(configuration: .ephemeral, delegate: NoRedirect(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }

        let groups = Dictionary(grouping: rooms) { [$0.serverOrigin?.absoluteString ?? "", $0.token] }
        var hadError = false

        for group in groups.values {
            guard !Task.isCancelled, let source = group.first, let origin = source.serverOrigin else { return false }
            let heads: [String: Int64]?
            do {
                heads = try await fetchInboxHeads(session: session, origin: origin, token: source.token)
            } catch {
                hadError = true
                continue
            }

            for room in group {
                guard !Task.isCancelled else { return false }
                guard room.stillAuthorized else { continue }
                let key = room.inboxKey
                let previous = defaults.string(forKey: key).flatMap { Int64($0) }
                if let heads {
                    guard let id = room.roomId, let head = heads[id], head != previous else { continue }
                    guard let previous, head > previous else {
                        defaults.set(String(head), forKey: key)
                        continue
                    }
                }
                guard let entries = try? await fetchInboxEntries(session: session, room: room), !Task.isCancelled else {
                    hadError = true
                    continue
                }
                guard room.stillAuthorized else { continue }
                let latest = entries.map(\.id).max() ?? 0
                guard let previous, latest > previous else {
                    if previous == nil { defaults.set(String(latest), forKey: key) }
                    continue
                }
                // 后台按班级合并本次读到的新来信，用最新一条生成摘要。这里的数量只覆盖本次返回的明细。
                let fresh = entries.reversed().filter { $0.id > previous }
                guard let newest = fresh.last else { continue }

                let content = UNMutableNotificationContent()
                content.title = room.label
                let trimmed = newest.text.trimmingCharacters(in: .whitespacesAndNewlines)
                let summary: String
                if newest.hasImage && trimmed.isEmpty {
                    summary = boardString("[图片]")
                } else if newest.hasImage {
                    summary = boardString("[图片] %@", trimmed)
                } else {
                    summary = trimmed.isEmpty ? boardString("收到一条新白板消息") : trimmed
                }
                content.body = fresh.count == 1 ? summary : boardString("收到 %d 条新消息：%@", fresh.count, summary)
                content.sound = .default
                content.userInfo = ["roomBase": room.base.absoluteString]

                let identifier = room.inboxKey + "." + String(latest)
                let notification = UNNotificationRequest(identifier: identifier, content: content, trigger: nil)
                do {
                    // 提交系统通知前后复核登录，处理系统调用期间退出的情况。
                    guard room.stillAuthorized, !Task.isCancelled else { continue }
                    try await center.add(notification)
                    guard room.stillAuthorized else {
                        center.removePendingNotificationRequests(withIdentifiers: [identifier])
                        center.removeDeliveredNotifications(withIdentifiers: [identifier])
                        continue
                    }
                    defaults.set(String(latest), forKey: key)
                } catch {
                    hadError = true
                }
            }
            // 后台同步检查白板上线/下线状态通知。
            if !Task.isCancelled,
               let notifyOn = try? await fetchBootNotify(session: session, origin: origin, token: source.token),
               let events = try? await fetchBoardStatusEvents(session: session, origin: origin, token: source.token) {
                let sKey = "board.status.seq." + origin.absoluteString + "|" + String(source.token.prefix(8))
                let latest = events.map(\.id).max() ?? 0
                let prev = defaults.string(forKey: sKey).flatMap { Int64($0) }
                if prev == nil {
                    defaults.set(String(latest), forKey: sKey)
                } else if let prev, latest > prev {
                    if notifyOn {
                        let fresh = events.filter { $0.id > prev }.sorted { $0.id < $1.id }
                        await postBoardStatusNotifications(fresh, originKey: origin.absoluteString)
                    }
                    defaults.set(String(latest), forKey: sKey)
                }
            }
        }
        return !hadError && !Task.isCancelled
    }

    nonisolated static func postBoardStatusNotifications(_ events: [BoardStatusEvent], originKey: String) async {
        guard !events.isEmpty else { return }
        if UserDefaults.standard.object(forKey: "notify.localBoardStatus") as? Bool == false { return }
        let center = UNUserNotificationCenter.current()
        let settings = await center.notificationSettings()
        guard settings.authorizationStatus == .authorized || settings.authorizationStatus == .provisional else { return }
        for ev in events.suffix(5) {
            let content = UNMutableNotificationContent()
            content.title = boardString("白板状态通知")
            content.body = ev.roomLabel + " " + boardString(ev.online ? "已上线" : "已下线")
            content.sound = .default
            content.userInfo = ["kind": "board-status", "roomId": ev.roomId]
            let req = UNNotificationRequest(identifier: "cb.status." + originKey + "." + String(ev.id), content: content, trigger: nil)
            try? await center.add(req)
        }
    }

    private nonisolated static func fetchBootNotify(session: URLSession, origin: URL, token: String) async throws -> Bool {
        var request = URLRequest(url: origin.appendingPathComponent("account/bootnotify"), timeoutInterval: 8)
        request.httpMethod = "POST"
        request.setValue("1", forHTTPHeaderField: "X-Board-Client")
        request.setValue(token, forHTTPHeaderField: "X-Board-Key")
        request.httpBody = Data("status".utf8)
        let (data, response) = try await session.data(for: request)
        try Task.checkCancellation()
        guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw URLError(.badServerResponse) }
        return String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines) == "on"
    }

    private nonisolated static func fetchBoardStatusEvents(session: URLSession, origin: URL, token: String) async throws -> [BoardStatusEvent] {
        var request = URLRequest(url: origin.appendingPathComponent("account/board-status-events"), timeoutInterval: 8)
        request.httpMethod = "POST"
        request.setValue("1", forHTTPHeaderField: "X-Board-Client")
        request.setValue(token, forHTTPHeaderField: "X-Board-Key")
        let (data, response) = try await session.data(for: request)
        try Task.checkCancellation()
        guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw URLError(.badServerResponse) }
        return String(decoding: data, as: UTF8.self).split(separator: "\n").compactMap { row in
            let p = row.split(separator: "\t", omittingEmptySubsequences: false)
            guard p.count >= 5, let id = Int64(p[0]), let ts = Double(p[4]) else { return nil }
            return BoardStatusEvent(id: id, roomId: String(p[1]), roomLabel: String(p[2]), online: p[3] == "online", date: Date(timeIntervalSince1970: ts))
        }
    }

    private nonisolated static func fetchInboxHeads(session: URLSession, origin: URL, token: String) async throws -> [String: Int64]? {
        var request = URLRequest(url: origin.appendingPathComponent("account/inbox-heads"), timeoutInterval: 8)
        request.httpMethod = "POST"
        request.setValue("1", forHTTPHeaderField: "X-Board-Client")
        request.setValue(token, forHTTPHeaderField: "X-Board-Key")
        let (data, response) = try await session.data(for: request)
        try Task.checkCancellation()
        let code = (response as? HTTPURLResponse)?.statusCode
        if code == 404 { return nil }
        guard code == 200 else { throw BoardError(boardString("无法读取授权教室。")) }
        var heads: [String: Int64] = [:]
        for row in String(decoding: data, as: UTF8.self).split(separator: "\n") {
            let fields = row.split(separator: "\t")
            guard fields.count == 2, let seq = Int64(fields[1]), seq >= 0 else { return nil }
            heads[String(fields[0])] = seq
        }
        return heads
    }

    private nonisolated static func fetchInboxEntries(session: URLSession, room: Connection) async throws -> [InboxEntry] {
        var request = URLRequest(url: room.base.appendingPathComponent("api/inbox"), timeoutInterval: 10)
        request.httpMethod = "POST"
        request.setValue("1", forHTTPHeaderField: "X-Board-Client")
        request.setValue(room.token, forHTTPHeaderField: "X-Board-Key")
        request.setValue("text/plain; charset=utf-8", forHTTPHeaderField: "Content-Type")
        request.httpBody = Data("images".utf8)
        let (data, response) = try await session.data(for: request)
        try Task.checkCancellation()
        guard (response as? HTTPURLResponse)?.statusCode == 200 else {
            throw BoardError(boardString("无法读取白板消息。"))
        }
        let raw = String(decoding: data, as: UTF8.self)
        return raw.split(separator: "\n").compactMap { row in
            let fields = row.split(separator: "\t", maxSplits: 3, omittingEmptySubsequences: false)
            guard fields.count >= 3, let id = Int64(fields[0]), id > 0,
                  let time = Double(fields[1]), time.isFinite else { return nil }
            return InboxEntry(id: id, source: room, date: Date(timeIntervalSince1970: time),
                              text: String(fields[2]), hasImage: fields.count == 4 && fields[3] == "image")
        }
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        if notification.request.content.userInfo["kind"] as? String == "board-status" {
            completionHandler([.banner, .list, .sound])
        } else {
            completionHandler([])
        }
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        let roomBase = response.notification.request.content.userInfo["roomBase"] as? String
        Task { @MainActor in
            if let roomBase, !roomBase.isEmpty {
                ShortcutNavigation.shared.destination = .inboxRoom(roomBase)
            } else {
                ShortcutNavigation.shared.destination = .inbox
            }
        }
        completionHandler()
    }
}

private extension View {
    @ViewBuilder func boardBottomAnchoredScroll() -> some View {
        if #available(iOS 17.0, *) {
            defaultScrollAnchor(.bottom)
        } else {
            self
        }
    }
}

@MainActor private struct BackgroundRefreshSettingsRow: View {
    let hasSchoolRooms: Bool
    @ObservedObject private var refresh = BoardBackgroundRefresh.shared

    var body: some View {
        Toggle(isOn: Binding(
            get: { refresh.isEnabled },
            set: { enabled in
                refresh.isEnabled = enabled
                if enabled {
                    Task {
                        if refresh.authorizationStatus == .notDetermined {
                            _ = await refresh.requestAuthorization()
                        } else {
                            await refresh.refreshAuthorizationStatus()
                        }
                        refresh.scheduleIfNeeded(hasSchoolRooms: hasSchoolRooms)
                    }
                } else {
                    refresh.scheduleIfNeeded(hasSchoolRooms: false)
                }
            }
        )) {
            Label(boardString("后台刷新与本地通知"), systemImage: "arrow.clockwise.circle")
        }
        if refresh.isEnabled && refresh.authorizationStatus == .denied {
            BoardRowButton(boardString("前往系统设置开启通知")) {
                if let url = URL(string: UIApplication.openSettingsURLString) {
                    UIApplication.shared.open(url)
                }
            }
            Text(boardString("系统通知权限已关闭，后台收到白板消息时无法弹窗提醒。"))
                .font(.footnote)
                .foregroundStyle(.secondary)
        } else {
            Text(boardString("开启后由 iOS 定期在后台拉取白板消息并弹出本地通知（约 15–30 分钟，划掉后台会暂停）。如需锁屏秒级到达，请同时配置下方 Bark 通知。"))
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
    }
}

@main struct ClassBoardApp: App {
    init() {
        BoardBackgroundRefresh.shared.register()
        let appearance = UITabBarAppearance()
        appearance.configureWithOpaqueBackground()
        appearance.backgroundColor = .secondarySystemGroupedBackground
        for item in [appearance.stackedLayoutAppearance, appearance.inlineLayoutAppearance,
                     appearance.compactInlineLayoutAppearance] {
            item.normal.iconColor = .label
            item.normal.titleTextAttributes = [.foregroundColor: UIColor.label]
        }
        let tabBar = UITabBar.appearance()
        tabBar.standardAppearance = appearance
        tabBar.scrollEdgeAppearance = appearance
        tabBar.unselectedItemTintColor = .label
    }

    var body: some Scene {
        WindowGroup {
            ControlView()
                .modifier(BoardAppearance())
                .onOpenURL { url in
                    guard let staged = SharedIncomingItem.stageIncomingURL(url) else { return }
                    switch staged.kind {
                    case .image: ShortcutNavigation.shared.destination = .sharedImage(staged.url)
                    case .audio: ShortcutNavigation.shared.destination = .sharedAudio(staged.url)
                    case .file: ShortcutNavigation.shared.destination = .sharedFile(staged.url)
                    }
                }
        }
    }
}

// MARK: - 聊天头像本地缓存、圆角显示、正方形裁剪器与设置项

// 清理任务运行在存储队列，头像视图在主线程。锁内只作同步文件操作，不等待网络。
private final class AvatarDisk: @unchecked Sendable {
    static let shared = AvatarDisk()
    private let lock = NSLock()
    private var epoch = 0
    var revision: Int {
        lock.lock(); defer { lock.unlock() }
        return epoch
    }
    func remove(_ url: URL) throws {
        lock.lock(); defer { lock.unlock() }
        try FileManager.default.removeItem(at: url)
        epoch &+= 1
        DispatchQueue.main.async { AvatarCache.shared.resetAfterCleanup() }
    }
    func commit(_ expected: Int, _ body: () -> Void) {
        lock.lock(); defer { lock.unlock() }
        if epoch == expected { body() }
    }
}

/// 头像本地持久化缓存：按服务器 origin 分目录存入 Caches/ClassBoardAvatars/<originHash>/，
/// 通过 index.json 记录 target -> 服务端哈希，仅在哈希变化或本地缺失时拉取，避免重复下载。
@MainActor final class AvatarCache: ObservableObject {
    static let shared = AvatarCache()
    @Published private(set) var version: Int = 0

    private let mem = NSCache<NSString, UIImage>()
    private var indexes: [String: [String: String]] = [:]
    private var originKeyCache: [URL: String] = [:]
    private var syncingOrigins: Set<String> = []
    private var lastReset = 0
    func resetAfterCleanup() {
        let current = AvatarDisk.shared.revision
        guard lastReset != current else { return }
        lastReset = current
        indexes.removeAll()
        mem.removeAllObjects()
        version &+= 1
    }

    private init() {
        mem.countLimit = 128
    }

    static func userTarget(_ uid: String) -> String {
        let s = uid.trimmingCharacters(in: .whitespacesAndNewlines)
        return s.isEmpty ? "" : "u:\(s)"
    }

    static func roomTarget(_ roomId: String) -> String {
        let s = roomId.trimmingCharacters(in: .whitespacesAndNewlines)
        return s.isEmpty ? "" : "r:\(s)"
    }

    private func originKey(_ origin: URL) -> String {
        if let hit = originKeyCache[origin] { return hit }
        let s = origin.absoluteString.lowercased()
        let digest = SHA256.hash(data: Data(s.utf8))
        let hex = digest.prefix(8).map { String(format: "%02x", $0) }.joined()
        originKeyCache[origin] = hex
        return hex
    }

    private func originDir(_ origin: URL) -> URL {
        let base = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let dir = base.appendingPathComponent("ClassBoardAvatars", isDirectory: true)
            .appendingPathComponent(originKey(origin), isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func safeFileName(_ target: String, hash: String) -> String {
        let safe = target.replacingOccurrences(of: ":", with: "_")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "\\", with: "_")
        return "\(safe)_\(hash).img"
    }

    private func loadIndex(_ origin: URL) -> [String: String] {
        let key = originKey(origin)
        if let cached = indexes[key] { return cached }
        let file = originDir(origin).appendingPathComponent("index.json")
        if let data = try? Data(contentsOf: file),
           let dict = try? JSONDecoder().decode([String: String].self, from: data) {
            indexes[key] = dict
            return dict
        }
        indexes[key] = [:]
        return [:]
    }

    private func saveIndex(_ origin: URL, _ dict: [String: String]) {
        let key = originKey(origin)
        indexes[key] = dict
        let file = originDir(origin).appendingPathComponent("index.json")
        if let data = try? JSONEncoder().encode(dict) {
            try? data.write(to: file, options: .atomic)
        }
    }

    func image(origin: URL?, target: String) -> UIImage? {
        guard let origin, !target.isEmpty else { return nil }
        let idx = loadIndex(origin)
        guard let hash = idx[target], !hash.isEmpty else { return nil }
        let memKey = "\(originKey(origin))|\(target)|\(hash)" as NSString
        if let hit = mem.object(forKey: memKey) { return hit }
        let file = originDir(origin).appendingPathComponent(safeFileName(target, hash: hash))
        guard let data = try? Data(contentsOf: file), let img = UIImage(data: data) else { return nil }
        mem.setObject(img, forKey: memKey)
        return img
    }

    func putLocal(origin: URL, target: String, hash: String, data: Data?) {
        guard !target.isEmpty else { return }
        var idx = loadIndex(origin)
        let dir = originDir(origin)
        if let oldHash = idx[target], !oldHash.isEmpty, oldHash != hash {
            try? FileManager.default.removeItem(at: dir.appendingPathComponent(safeFileName(target, hash: oldHash)))
        }
        if hash.isEmpty || data == nil || data!.isEmpty {
            idx.removeValue(forKey: target)
        } else if let data, let img = UIImage(data: data) {
            let file = dir.appendingPathComponent(safeFileName(target, hash: hash))
            try? data.write(to: file, options: .atomic)
            idx[target] = hash
            let memKey = "\(originKey(origin))|\(target)|\(hash)" as NSString
            mem.setObject(img, forKey: memKey)
        }
        saveIndex(origin, idx)
        version &+= 1
    }

    /// 增量同步头像：仅下载哈希变更或本地磁盘缺失的头像，已缓存头像直接复用本地文件。
    func sync(board: BoardControl, origin: URL, token: String) async {
        let key = originKey(origin)
        guard !syncingOrigins.contains(key) else { return }
        syncingOrigins.insert(key)
        defer { syncingOrigins.remove(key) }
        resetAfterCleanup()
        let revision = AvatarDisk.shared.revision
        guard let remote = try? await board.avatarHashes(origin: origin, token: token),
              revision == AvatarDisk.shared.revision else { return }
        var idx = loadIndex(origin)
        let dir = originDir(origin)
        var changed = false

        // 清理服务端已清除的本地头像
        for (target, oldHash) in idx where remote[target] == nil {
            try? FileManager.default.removeItem(at: dir.appendingPathComponent(safeFileName(target, hash: oldHash)))
            idx.removeValue(forKey: target)
            changed = true
        }

        // 仅拉取新增或哈希变更的头像
        for (target, newHash) in remote {
            guard revision == AvatarDisk.shared.revision else { return }
            let file = dir.appendingPathComponent(safeFileName(target, hash: newHash))
            if idx[target] == newHash && FileManager.default.fileExists(atPath: file.path) {
                continue
            }
            if let oldHash = idx[target], oldHash != newHash {
                try? FileManager.default.removeItem(at: dir.appendingPathComponent(safeFileName(target, hash: oldHash)))
            }
            if let data = try? await board.avatarGet(origin: origin, token: token, target: target),
               !data.isEmpty, let img = UIImage(data: data) {
                AvatarDisk.shared.commit(revision) { try? data.write(to: file, options: .atomic) }
                guard revision == AvatarDisk.shared.revision else { return }
                idx[target] = newHash
                let memKey = "\(key)|\(target)|\(newHash)" as NSString
                mem.setObject(img, forKey: memKey)
                changed = true
            }
        }

        if changed {
            AvatarDisk.shared.commit(revision) { saveIndex(origin, idx) }
            version &+= 1
        }
    }
}

/// 统一聊天头像视图：微圆角正方形（约 22% 圆角），未设置时默认显示 👽。
@MainActor private struct AvatarView: View {
    @ObservedObject private var cache = AvatarCache.shared
    @Environment(\.colorScheme) private var scheme
    let origin: URL?
    let target: String
    let size: CGFloat

    var body: some View {
        let _ = cache.version
        let radius = max(5, size * 0.22)
        Group {
            if let img = cache.image(origin: origin, target: target) {
                Image(uiImage: img)
                    .resizable()
                    .scaledToFill()
            } else {
                ZStack {
                    RoundedRectangle(cornerRadius: radius, style: .continuous)
                        .fill(scheme == .dark ? Color(white: 0.22) : Color(red: 234/255, green: 242/255, blue: 250/255))
                    Text("👽")
                        .font(.system(size: size * 0.58))
                }
            }
        }
        .frame(width: size, height: size)
        .clipShape(RoundedRectangle(cornerRadius: radius, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: radius, style: .continuous)
                .stroke(Color.primary.opacity(scheme == .dark ? 0.14 : 0.08), lineWidth: 0.75)
        )
    }
}

private struct AvatarCropPayload: Identifiable {
    let id = UUID()
    let target: String
    let title: String
    let image: UIImage
}

/// 正方形头像裁剪界面：支持拖动平移、双指捏合与滑块缩放，导出 256×256 JPEG（<=240KB）。
@MainActor private struct SquareAvatarCropSheet: View {
    let payload: AvatarCropPayload
    let onCancel: () -> Void
    let onConfirm: (Data) -> Void

    @State private var scale: CGFloat = 1.0
    @State private var lastScale: CGFloat = 1.0
    @State private var offset: CGSize = .zero
    @State private var lastOffset: CGSize = .zero

    private let cropSide: CGFloat = 280

    private func baseDrawSize(for img: UIImage) -> CGSize {
        let w = max(1, img.size.width)
        let h = max(1, img.size.height)
        let ratio = max(cropSide / w, cropSide / h)
        return CGSize(width: w * ratio, height: h * ratio)
    }

    private func clampOffset(_ raw: CGSize, currentScale: CGFloat) -> CGSize {
        let base = baseDrawSize(for: payload.image)
        let maxX = max(0, (base.width * currentScale - cropSide) / 2)
        let maxY = max(0, (base.height * currentScale - cropSide) / 2)
        return CGSize(
            width: min(maxX, max(-maxX, raw.width)),
            height: min(maxY, max(-maxY, raw.height))
        )
    }

    private func renderCroppedJPEG() -> Data? {
        let outSide: CGFloat = 256
        let base = baseDrawSize(for: payload.image)
        let factor = outSide / cropSide
        let drawW = base.width * scale * factor
        let drawH = base.height * scale * factor
        let clamped = clampOffset(offset, currentScale: scale)
        let originX = (outSide - drawW) / 2 + clamped.width * factor
        let originY = (outSide - drawH) / 2 + clamped.height * factor
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        format.opaque = true
        let renderer = UIGraphicsImageRenderer(size: CGSize(width: outSide, height: outSide), format: format)
        let rendered = renderer.image { _ in
            UIColor.white.setFill()
            UIRectFill(CGRect(x: 0, y: 0, width: outSide, height: outSide))
            payload.image.draw(in: CGRect(x: originX, y: originY, width: drawW, height: drawH))
        }
        for quality in [CGFloat(0.86), 0.72, 0.56] {
            if let data = rendered.jpegData(compressionQuality: quality), data.count <= 245_000 {
                return data
            }
        }
        return rendered.jpegData(compressionQuality: 0.45)
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 18) {
                Text(boardString("拖动或缩放图片，裁剪为正方形头像"))
                    .font(.footnote).foregroundStyle(.secondary)
                    .padding(.top, 8)
                let base = baseDrawSize(for: payload.image)
                let corner = cropSide * 0.22
                ZStack {
                    Color.black.opacity(0.92)
                    Image(uiImage: payload.image)
                        .resizable()
                        .frame(width: base.width * scale, height: base.height * scale)
                        .offset(offset)
                        .gesture(
                            DragGesture()
                                .onChanged { value in
                                    let next = CGSize(
                                        width: lastOffset.width + value.translation.width,
                                        height: lastOffset.height + value.translation.height
                                    )
                                    offset = clampOffset(next, currentScale: scale)
                                }
                                .onEnded { _ in
                                    lastOffset = offset
                                }
                        )
                        .simultaneousGesture(
                            MagnificationGesture()
                                .onChanged { value in
                                    let next = min(4.0, max(1.0, lastScale * value))
                                    scale = next
                                    offset = clampOffset(offset, currentScale: next)
                                }
                                .onEnded { _ in
                                    lastScale = scale
                                    lastOffset = offset
                                }
                        )
                }
                .frame(width: cropSide, height: cropSide)
                .clipShape(RoundedRectangle(cornerRadius: corner, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: corner, style: .continuous)
                        .stroke(Color.accentColor, lineWidth: 2)
                )

                HStack(spacing: 12) {
                    Image(systemName: "minus.magnifyingglass").foregroundStyle(.secondary)
                    Slider(value: Binding(
                        get: { Double(scale) },
                        set: { val in
                            let s = CGFloat(val)
                            scale = s
                            lastScale = s
                            offset = clampOffset(offset, currentScale: s)
                            lastOffset = offset
                        }
                    ), in: 1.0...4.0)
                    Image(systemName: "plus.magnifyingglass").foregroundStyle(.secondary)
                }
                .padding(.horizontal, 28)

                Spacer()
            }
            .navigationTitle(payload.title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(boardString("取消")) { onCancel() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(boardString("使用头像")) {
                        if let data = renderCroppedJPEG() { onConfirm(data) }
                    }.fontWeight(.semibold)
                }
            }
        }
    }
}

/// 设置页「头像设置」分区：支持设置/恢复教师本人头像及当前选中班级的头像。
@MainActor private struct AvatarSettingsSection: View {
    @ObservedObject var board: BoardControl
    let origin: URL
    let token: String

    @State private var pickedSelf: PhotosPickerItem?
    @State private var pickedRoom: PhotosPickerItem?
    @State private var cropPayload: AvatarCropPayload?
    @State private var busy = false
    @State private var status = ""

    private var selfTarget: String { AvatarCache.userTarget(board.signedInUser) }
    private var currentRoom: Connection? {
        guard let c = board.connection, c.roomId != nil else { return nil }
        return c
    }

    private func loadPicked(_ item: PhotosPickerItem, target: String, title: String) {
        Task {
            guard let raw = try? await item.loadTransferable(type: Data.self),
                  let img = UIImage(data: raw) else {
                status = boardString("无法读取所选图片。")
                return
            }
            cropPayload = AvatarCropPayload(target: target, title: title, image: img)
        }
    }

    private func upload(target: String, data: Data) {
        busy = true
        status = data.isEmpty ? boardString("正在恢复默认头像…") : boardString("正在上传头像…")
        Task {
            defer { busy = false }
            do {
                let apiTarget = target.hasPrefix("r:") ? target : "me"
                let hash = try await board.avatarSet(origin: origin, token: token, target: apiTarget, data: data)
                let cacheTarget = target.hasPrefix("r:") ? target : selfTarget
                if !cacheTarget.isEmpty {
                    AvatarCache.shared.putLocal(origin: origin, target: cacheTarget, hash: data.isEmpty ? "" : hash, data: data.isEmpty ? nil : data)
                }
                status = data.isEmpty ? boardString("已恢复默认头像 👽") : boardString("头像已更新。")
            } catch {
                status = error.localizedDescription
            }
        }
    }

    var body: some View {
        Section {
            HStack(spacing: 12) {
                AvatarView(origin: origin, target: selfTarget, size: 46)
                VStack(alignment: .leading, spacing: 2) {
                    Text(boardString("我的头像")).font(.body.weight(.semibold))
                    Text(boardString("未设置时默认显示 👽")).font(.caption).foregroundStyle(.secondary)
                }
                Spacer(minLength: 4)
                PhotosPicker(selection: $pickedSelf, matching: .images) {
                    Text(boardString("更换")).font(.subheadline.weight(.medium))
                }.buttonStyle(.bordered).disabled(busy || selfTarget.isEmpty)
                Button(boardString("恢复")) {
                    upload(target: selfTarget, data: Data())
                }.buttonStyle(.bordered).font(.subheadline).disabled(busy || selfTarget.isEmpty)
            }
            .padding(.vertical, 2)

            if let room = currentRoom, let rid = room.roomId {
                let rTarget = AvatarCache.roomTarget(rid)
                HStack(spacing: 12) {
                    AvatarView(origin: origin, target: rTarget, size: 46)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(boardString("班级头像")).font(.body.weight(.semibold))
                        Text(room.label).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                    }
                    Spacer(minLength: 4)
                    PhotosPicker(selection: $pickedRoom, matching: .images) {
                        Text(boardString("更换")).font(.subheadline.weight(.medium))
                    }.buttonStyle(.bordered).disabled(busy)
                    Button(boardString("恢复")) {
                        upload(target: rTarget, data: Data())
                    }.buttonStyle(.bordered).font(.subheadline).disabled(busy)
                }
                .padding(.vertical, 2)
            }

            if !status.isEmpty {
                Text(status).font(.caption).foregroundStyle(.secondary)
            }
        } header: {
            Text(boardString("头像设置"))
        }
        .task {
            await AvatarCache.shared.sync(board: board, origin: origin, token: token)
        }
        .onChange(of: pickedSelf) { item in
            guard let item else { return }
            pickedSelf = nil
            loadPicked(item, target: selfTarget, title: boardString("裁剪我的头像"))
        }
        .onChange(of: pickedRoom) { item in
            guard let item, let rid = currentRoom?.roomId else { return }
            pickedRoom = nil
            loadPicked(item, target: AvatarCache.roomTarget(rid), title: boardString("裁剪班级头像"))
        }
        .sheet(item: $cropPayload) { payload in
            SquareAvatarCropSheet(
                payload: payload,
                onCancel: { cropPayload = nil },
                onConfirm: { data in
                    let target = payload.target
                    cropPayload = nil
                    upload(target: target, data: data)
                }
            )
        }
    }
}
