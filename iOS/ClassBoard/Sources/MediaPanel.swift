// 媒体工作区负责录音、图片编辑与文件选择。传输目标和投递期限仍由当前班级会话决定。
import SwiftUI
import Combine
import CoreTransferable
import PhotosUI
import Photos
import ImageIO
import UniformTypeIdentifiers
import UIKit
import AVFoundation
import Speech
import CryptoKit

// 非主线程按块计算完整摘要，任务取消时尽快关闭文件。摘要用于恢复同一教室的中转上传。
private func transferDigest(_ url: URL) async throws -> String {
    let file = try FileHandle(forReadingFrom: url)
    defer { try? file.close() }
    var hash = SHA256()
    while let bytes = try file.read(upToCount: 262144), !bytes.isEmpty {
        try Task.checkCancellation()
        hash.update(data: bytes)
    }
    return hash.finalize().map { String(format: "%02x", $0) }.joined()
}

struct LocalShelf: View {
    let kind: String
    let current: () throws -> Data
    let choose: (Data) throws -> Void
    @State private var name = ""
    @State private var entries: [URL] = []
    @State private var note = ""
    private var directory: URL {
        FileManager.default.urls(for:.applicationSupportDirectory,in:.userDomainMask)[0]
            .appendingPathComponent("ClassBoardShelf").appendingPathComponent(kind)
    }
    private func reload() {
        entries = ((try? FileManager.default.contentsOfDirectory(at:directory, includingPropertiesForKeys:nil)) ?? [])
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
    }
    var body: some View {
        DisclosureGroup(boardString("本机常用")+kind) {
            TextField(boardString("素材名称"),text:$name)
            BoardRowButton(boardString("保存到素材库")) {
                do {
                    let n = name.trimmingCharacters(in:.whitespacesAndNewlines)
                    guard !n.isEmpty, n.count<=40, !n.hasPrefix("."), !n.contains("/"), !n.contains(":") else { throw BoardError(boardString("请输入有效的素材名称，最多 40 字。")) }
                    let data = try current()
                    guard !data.isEmpty else { throw BoardError(boardString("请先准备素材。")) }
                    try FileManager.default.createDirectory(at:directory,withIntermediateDirectories:true)
                    try data.write(to:directory.appendingPathComponent(n),options:.withoutOverwriting)
                    reload(); name=""; note=boardString("已保存")
                } catch { note=error.localizedDescription }
            }
            ForEach(entries,id:\.self) { file in
                HStack {
                    Button {
                        do { try choose(Data(contentsOf: file)); note = boardString("已载入") }
                        catch { note = error.localizedDescription }
                    } label: {
                        Text(file.lastPathComponent).frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                    }
                    Button(role: .destructive) {
                        do { try FileManager.default.removeItem(at: file); reload() }
                        catch { note = error.localizedDescription }
                    } label: {
                        Image(systemName: "trash").frame(minWidth: 44, minHeight: 44)
                    }.accessibilityLabel(boardString("删除素材"))
                }.buttonStyle(BoardPressStyle(.plain))
            }
            if !note.isEmpty { Text(note).font(.caption) }
        }.onAppear { reload() }
    }
}

struct VoiceClip: Identifiable {
    let id = UUID()
    let data: Data
    let recordedAt: Date

    var name: String {
        let date = Calendar.current.dateComponents([.year, .month, .day, .hour, .minute, .second], from: recordedAt)
        return String(format: "录音-%04d%02d%02d-%02d%02d%02d", date.year ?? 0, date.month ?? 0, date.day ?? 0,
                      date.hour ?? 0, date.minute ?? 0, date.second ?? 0)
    }
    var duration: String {
        let seconds = max(0, data.count - 44) / 48_000
        return String(format: "%d:%02d", seconds / 60, seconds % 60)
    }
}

@MainActor struct VoiceComposer: View {
    @Environment(\.boardFamily) private var boardFamily
    @ObservedObject var board: BoardControl
    let room: Connection
    @ObservedObject var live: SpeechSession
    let beforeRecord: () -> Void
    let onClip: (VoiceClip) -> Void
    @State private var audioOwner = UUID()
    @State private var recorder: AVAudioRecorder?
    @State private var clip: URL?
    @State private var hasRecorded = false
    @State private var prompt = ""
    @State private var requesting = false
    @State private var recording = false
    @State private var visible = false
    @State private var levels = [CGFloat](repeating: 0.08, count: 12)
    @State private var startedAt = Date()
    @State private var elapsed = 0
    @State private var blink = false
    private let pulse = Timer.publish(every: 0.15, on: .main, in: .common).autoconnect()

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if recording {
                // 录音中横幅：闪烁红点 + 计时 + 实时音量条
                HStack(spacing: 10) {
                    Circle().fill(Color.red).frame(width: 10, height: 10).opacity(blink ? 0.25 : 1)
                    Text(boardString("正在录音")).font(.subheadline.bold()).foregroundColor(.red)
                    Text(String(format: "%02d:%02d / 01:59", elapsed / 60, elapsed % 60))
                        .font(.subheadline.monospacedDigit()).foregroundColor(.red)
                    Spacer(minLength: 4)
                    HStack(alignment: .center, spacing: 3) {
                        ForEach(levels.indices, id: \.self) { i in
                            Capsule().fill(Color.red).frame(width: 3, height: max(3, 22 * levels[i]))
                        }
                    }.frame(height: 22).animation(.easeOut(duration: 0.12), value: levels)
                }
                .padding(.horizontal, 12).padding(.vertical, 7)
                .background(RoundedRectangle(cornerRadius: 12).fill(Color.red.opacity(0.12)))
                .transition(.opacity)
            }
            GeometryReader { geometry in
                let unit = max(0, geometry.size.width - 8) / 4
                HStack(spacing: 8) {
                    Button {
                        if recording { finish() } else { beforeRecord(); start() }
                    } label: {
                        Label(recording ? String(format: boardString("结束录音 %02d:%02d"), elapsed / 60, elapsed % 60) : (hasRecorded ? boardString("重新录音") : boardString("开始录音")),
                              systemImage: recording ? "stop.circle.fill" : "mic.fill")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(BoardPressStyle(.prominent)).tint(recording ? BoardPalette.recording : boardFamily.action)
                    .frame(width: unit * 3)
                    .disabled(requesting || board.busy || live.active)
                    LiveSpeechButton(board: board, room: room, live: live, iconOnly: true, beforeStart: beforeRecord)
                        .frame(width: unit)
                        .disabled(requesting || recording)
                }
            }.frame(height: 52)
            if !prompt.isEmpty { Text(prompt).font(.footnote) }
        }
        .animation(.easeInOut(duration: 0.2), value: recording)
        .onAppear { visible = true }
        .onReceive(pulse) { _ in
            guard recording else { return }
            if recorder?.isRecording == false { finish(); return }
            elapsed = max(0, Int(Date().timeIntervalSince(startedAt)))
            blink.toggle()
            recorder?.updateMeters()
            let db = recorder?.averagePower(forChannel: 0) ?? -60
            let level = CGFloat(max(0.06, min(1, (db + 50) / 50)))
            levels = Array(levels.dropFirst()) + [level]
        }
        .onDisappear {
            visible = false
            if recording { finish() }
            recorder = nil
            if let url = clip { try? FileManager.default.removeItem(at: url) }
            clip = nil
            recording = false
            deactivate()
        }
    }
    private func deactivate() {
        if TeacherDictation.releaseAudio(audioOwner) {
            try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
        }
    }
    private func finish() {
        recorder?.stop()
        recorder = nil
        recording = false
        deactivate()
        prompt = boardString("录音已结束，可试听或发送。")
        if let url = clip {
            defer { try? FileManager.default.removeItem(at: url); clip = nil }
            do {
                onClip(VoiceClip(data: try packet(url), recordedAt: startedAt))
                hasRecorded = true
            } catch { prompt = boardString("录音未能读取，请重录。") }
        }
    }
    private func start() {
        requesting = true
        let session = AVAudioSession.sharedInstance()
        session.requestRecordPermission { allowed in
            DispatchQueue.main.async {
                requesting = false
                guard visible else { return }
                guard allowed else { prompt = boardString("请在 iPhone 设置中允许课堂白板使用麦克风。"); return }
                let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".caf")
                do {
                    TeacherDictation.claimAudio(audioOwner)
                    try session.setCategory(.playAndRecord, mode: .default, options: [.defaultToSpeaker])
                    try session.setActive(true)
                    let settings: [String: Any] = [AVFormatIDKey: kAudioFormatLinearPCM,
                        AVSampleRateKey: 24000.0, AVNumberOfChannelsKey: 1,
                        AVLinearPCMBitDepthKey: 16, AVLinearPCMIsFloatKey: false, AVLinearPCMIsBigEndianKey: false]
                    let mic = try AVAudioRecorder(url: url, settings: settings)
                    mic.isMeteringEnabled = true
                    guard mic.record(forDuration: 119) else { throw BoardError(boardString("无法开始录音。")) }
                    if let old = clip { try? FileManager.default.removeItem(at: old) }
                    clip = url
                    recorder = mic
                    startedAt = Date()
                    elapsed = 0
                    levels = [CGFloat](repeating: 0.08, count: 12)
                    recording = true
                    prompt = boardString("录音中，点结束后可试听。")
                } catch {
                    try? FileManager.default.removeItem(at: url)
                    deactivate()
                    prompt = boardString("无法开始录音，请检查麦克风。")
                }
            }
        }
    }
    private func packet(_ url: URL) throws -> Data {
        let file = try AVAudioFile(forReading: url, commonFormat: .pcmFormatInt16, interleaved: false)
        let format = file.processingFormat
        guard format.sampleRate == 24000, format.channelCount == 1, file.length > 0, file.length <= 2880000,
              let buffer = AVAudioPCMBuffer(pcmFormat: format, frameCapacity: AVAudioFrameCount(file.length)) else {
            throw BoardError(boardString("录音格式有误。"))
        }
        try file.read(into: buffer)
        guard let samples = buffer.int16ChannelData?[0], buffer.frameLength > 0 else { throw BoardError(boardString("录音为空。")) }
        let bytes = UInt32(buffer.frameLength) * 2
        var data = Data()
        func appendLE<T: FixedWidthInteger>(_ value: T) {
            var le = value.littleEndian
            withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
        }
        data.append(contentsOf: "RIFF".utf8)
        appendLE(bytes + 36)
        data.append(contentsOf: "WAVEfmt ".utf8)
        appendLE(UInt32(16))
        appendLE(UInt16(1))
        appendLE(UInt16(1))
        appendLE(UInt32(24000))
        appendLE(UInt32(48000))
        appendLE(UInt16(2))
        appendLE(UInt16(16))
        data.append(contentsOf: "data".utf8)
        appendLE(bytes)
        data.append(Data(bytes: samples, count: Int(bytes)))
        return data
    }
}

struct ExpiryPicker: View {
    @Binding var value: Int
    var body: some View {
        Picker(boardString("消息有效期"),selection:$value) {
            Text(boardString("立即发送")).tag(0); Text(boardString("1 分钟")).tag(60); Text(boardString("10 分钟")).tag(600); Text(boardString("1 小时")).tag(3600); Text(boardString("24 小时")).tag(86400)
        }
    }
}

struct NativeCamera: UIViewControllerRepresentable {
    let receive: (UIImage?) -> Void
    final class Delegate: NSObject, UIImagePickerControllerDelegate, UINavigationControllerDelegate {
        let receive: (UIImage?) -> Void
        init(_ receive: @escaping (UIImage?) -> Void) { self.receive = receive }
        func imagePickerControllerDidCancel(_ picker: UIImagePickerController) { receive(nil) }
        func imagePickerController(_ picker: UIImagePickerController, didFinishPickingMediaWithInfo info: [UIImagePickerController.InfoKey: Any]) {
            receive(info[.originalImage] as? UIImage)
        }
    }
    func makeCoordinator() -> Delegate { Delegate(receive) }
    func makeUIViewController(context: Context) -> UIImagePickerController {
        let picker = UIImagePickerController()
        picker.sourceType = .camera
        picker.delegate = context.coordinator
        return picker
    }
    func updateUIViewController(_ controller: UIImagePickerController, context: Context) {}
}

enum MediaFile {
    static func jpeg(_ source: CGImageSource) throws -> Data {
        let options: [CFString: Any] = [kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true, kCGImageSourceThumbnailMaxPixelSize: 3840]
        guard let cg = CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary),
              let data = UIImage(cgImage: cg).jpegData(compressionQuality: 0.92), data.count <= 6*1024*1024 else {
            throw BoardError(boardString("图片无法读取或太大，请换一张。"))
        }
        return data
    }
    static let maxVoiceBytes = 600 * 24_000 * 2
    static func wave(_ url: URL) throws -> Data {
        let file = try AVAudioFile(forReading: url)
        let input = file.processingFormat
        guard Double(file.length) <= input.sampleRate * 600 else {
            throw BoardError(boardString("本地语音不能超过 10 分钟。"))
        }
        guard file.length > 0,
              let target = AVAudioFormat(commonFormat: .pcmFormatInt16, sampleRate: 24000, channels: 1, interleaved: false),
              let converter = AVAudioConverter(from: input, to: target),
              let chunk = AVAudioPCMBuffer(pcmFormat: input, frameCapacity: 8192),
              let output = AVAudioPCMBuffer(pcmFormat: target, frameCapacity: 8192) else { throw BoardError(boardString("无法读取这个音频文件。")) }
        var pcm = Data()
        var failed = false
        while true {
            var err: NSError?
            let result = converter.convert(to: output, error: &err) { count, state in
                do { try file.read(into: chunk, frameCount: min(count, chunk.frameCapacity)) }
                catch { failed = true; state.pointee = .endOfStream; return nil }
                state.pointee = chunk.frameLength > 0 ? .haveData : .endOfStream
                return chunk.frameLength > 0 ? chunk : nil
            }
            if failed || result == .error { throw BoardError(boardString("无法转换这个音频文件。")) }
            if let p = output.int16ChannelData?[0], output.frameLength > 0 {
                pcm.append(Data(bytes: p, count: Int(output.frameLength)*2))
            }
            guard pcm.count <= maxVoiceBytes else { throw BoardError(boardString("本地语音不能超过 10 分钟。")) }
            if result == .endOfStream { break }
            if output.frameLength == 0 { throw BoardError(boardString("音频解码中断。")) }
        }
        guard !pcm.isEmpty else { throw BoardError(boardString("音频为空。")) }
        var data = Data("RIFF".utf8)
        func number<T: FixedWidthInteger>(_ n: T) {
            var le = n.littleEndian
            withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
        }
        number(UInt32(36+pcm.count)); data.append(Data("WAVEfmt ".utf8)); number(UInt32(16))
        number(UInt16(1)); number(UInt16(1)); number(UInt32(24000)); number(UInt32(48000))
        number(UInt16(2)); number(UInt16(16)); data.append(Data("data".utf8)); number(UInt32(pcm.count)); data.append(pcm)
        return data
    }
}
struct WaveDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.wav] }
    var data: Data
    init(data: Data) { self.data = data }
    init(configuration: ReadConfiguration) throws { data = configuration.file.regularFileContents ?? Data() }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper { FileWrapper(regularFileWithContents: data) }
}
enum ClassroomFileSize {
    static let chunk = 1_048_576
    static let local = 2048 * chunk
    static let relay = 512 * chunk
}

struct ClassroomAlbumFile: Transferable {
    let url: URL

    static var transferRepresentation: some TransferRepresentation {
        FileRepresentation(importedContentType: .movie) { try copy($0.file) }
        FileRepresentation(importedContentType: .image) { try copy($0.file) }
    }

    private static func copy(_ source: URL) throws -> Self {
        let manager = FileManager.default
        let directory = manager.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        let size = try source.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
        guard (1...ClassroomFileSize.local).contains(size) else {
            throw BoardError(boardString("请选择 1 字节至 2048 MiB 的文件。"))
        }
        try manager.createDirectory(at: directory, withIntermediateDirectories: true)
        let target = directory.appendingPathComponent(source.lastPathComponent)
        do {
            try manager.copyItem(at: source, to: target)
            return Self(url: target)
        } catch {
            try? manager.removeItem(at: directory)
            throw error
        }
    }
}

enum BoardNoticeTone {
    case progress, success, error

    func color(_ scheme: ColorScheme) -> Color {
        let dark = scheme == .dark
        switch self {
        case .progress: return dark ? Color(red: 0.57, green: 0.78, blue: 1) : Color(red: 0.12, green: 0.35, blue: 0.69)
        case .success: return dark ? Color(red: 0.51, green: 0.88, blue: 0.67) : Color(red: 0.08, green: 0.39, blue: 0.23)
        case .error: return dark ? Color(red: 1, green: 0.61, blue: 0.60) : Color(red: 0.69, green: 0.16, blue: 0.18)
        }
    }
}

@MainActor struct ClassroomFileDelivery: View {
    @ObservedObject var board: BoardControl
    let room: Connection
    @ObservedObject private var sharedItem = SharedIncomingItem.shared
    @Environment(\.colorScheme) private var scheme
    @State private var importing = false
    @State private var picked: PhotosPickerItem?
    @State private var preparing: Task<Void, Never>?
    @State private var receiptLocal = false
    @State private var tone: BoardNoticeTone = .progress
    @State private var upload: Task<Void, Never>?
    @State private var pollTask: Task<Void, Never>?
    @State private var receipt: String?
    @State private var checking = false
    @State private var note = ""

    private enum Source { case files, album, shared }
    private struct Draft: Identifiable {
        let id = UUID()
        let url: URL
        let size: Int
        let source: Source
        let roomURL: URL
    }
    @State private var draft: Draft?

    // 仅相册导入的临时副本由本页持有。系统分享草稿取消后仍可发送，文件选择器的源文件永不删除。
    private func discardAlbum(_ url: URL, source: Source) {
        if source == .album { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
    }

    private func review(_ url: URL, source: Source) {
        guard upload == nil, draft == nil else { discardAlbum(url, source: source); return }
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        do {
            let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
            guard (1...ClassroomFileSize.local).contains(size) else {
                throw BoardError(boardString("请选择 1 字节至 2048 MiB 的文件。"))
            }
            note = ""
            draft = Draft(url: url, size: size, source: source, roomURL: room.base)
        } catch {
            discardAlbum(url, source: source)
            tone = .error
            note = error.localizedDescription
        }
    }

    private func confirmation(_ item: Draft) -> Alert {
        let bytes = ByteCountFormatter.string(fromByteCount: Int64(item.size), countStyle: .file)
        let target = boardString("发送到 %@", room.label)
        return Alert(title: Text(boardString("确认发送文件？")),
                     message: Text("\(item.url.lastPathComponent) · \(bytes)\n\(target)"),
                     primaryButton: .default(Text(boardString("发送"))) { send(item) },
                     secondaryButton: .cancel(Text(boardString("取消"))) {
                         discardAlbum(item.url, source: item.source)
                     })
    }

    private func send(_ item: Draft) {
        let url = item.url
        guard upload == nil, item.roomURL == room.base, board.connection?.base == room.base,
              board.connection?.token == room.token,
              item.source != .shared || sharedItem.stagedFileURL == url else {
            discardAlbum(url, source: item.source)
            tone = .error
            note = boardString("教室或文件已更改，请重新选择。")
            return
        }
        // 确认后将临时文件所有权交给上传任务。再次核对大小，避免发送已被替换的内容。
        let temporary = item.source != .files
        if item.source == .shared { sharedItem.stagedFileURL = nil }
        pollTask?.cancel()
        receipt = nil
        tone = .progress
        note = boardString("正在准备 %@…", url.lastPathComponent)
        upload = Task {
            defer {
                upload = nil
                if temporary { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
            }
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            var id: String?
            var local = false
            do {
                let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
                guard size == item.size else { throw BoardError(boardString("文件已更改，请重新选择。")) }
                let chunkSize = ClassroomFileSize.chunk
                guard (1...ClassroomFileSize.local).contains(size) else {
                    throw BoardError(boardString("请选择 1 字节至 2048 MiB 的文件。"))
                }
                local = await board.supportsLocalFiles(room)
                try Task.checkCancellation()
                guard local || size <= ClassroomFileSize.relay else {
                    throw BoardError(boardString("学校服务器中转每个文件最多 512 MiB。大文件请连接白板所在的局域网。"))
                }
                let file = try FileHandle(forReadingFrom: url)
                defer { try? file.close() }
                let metadata = "\(size)\n\(url.lastPathComponent)"
                let token: String
                var offset = 0
                if local {
                    token = try await board.classroomFile(room, "filebegin", metadata, local: true)
                } else {
                    let digest = try await transferDigest(url)
                    try Task.checkCancellation()
                    let opened = try await board.classroomFile(room, "fileopen", digest + "\n" + metadata, local: false)
                    let parts = opened.split(separator: "|", omittingEmptySubsequences: false)
                    guard parts.count == 2, let saved = Int(parts[1]), (0...size).contains(saved) else {
                        throw BoardError(boardString("未收到有效的文件编号。"))
                    }
                    token = String(parts[0])
                    offset = saved
                    try file.seek(toOffset: UInt64(saved))
                }
                guard token.range(of: "^[a-f0-9]{32}$", options: .regularExpression) != nil else {
                    throw BoardError(boardString("未收到有效的文件编号。"))
                }
                id = token
                // 直传和中转均按整批读取到全部确认的耗时调节下一批块长，重试不能改变本块正文。
                var blockSize = local ? chunkSize : min(chunkSize, 256 * 1024)
                while offset < size {
                    try Task.checkCancellation()
                    let started = ProcessInfo.processInfo.systemUptime
                    // 单线程读文件，最多三个独立网络任务。取消时等待子任务退出后再关闭文件。
                    let direct = local
                    try await withThrowingTaskGroup(of: Void.self) { group in
                        for _ in 0..<3 {
                            if offset == size { break }
                            guard let data = try file.read(upToCount: min(blockSize, size - offset)), !data.isEmpty else {
                                throw BoardError(boardString("文件已更改，请重新选择。"))
                            }
                            let position = offset
                            let packet = Data(token.utf8) + data
                            offset += data.count
                            group.addTask { [board] in
                                var retries = 0
                                while true {
                                    try Task.checkCancellation()
                                    do {
                                        _ = try await board.classroomFile(room, "filechunk", revision: position, payload: packet, local: direct)
                                        break
                                    } catch let error as URLError {
                                        guard !direct, room.base.scheme == "https", retries < 2,
                                              error.code == .timedOut || error.code == .networkConnectionLost || error.code == .notConnectedToInternet else { throw error }
                                        try await Task.sleep(nanoseconds: retries == 0 ? 300_000_000 : 900_000_000)
                                        retries += 1
                                    }
                                }
                            }
                        }
                        try await group.waitForAll()
                    }
                    let elapsed = ProcessInfo.processInfo.systemUptime - started
                    if elapsed > 1.2 { blockSize = max(65536, blockSize / 2) }
                    else if elapsed < 0.35 { blockSize = min(chunkSize, blockSize * 2) }
                    note = boardString("正在上传 %d%%", Int(offset * 100 / size))
                }
                _ = try await board.classroomFile(room, "filefinish", token, local: local)
                receipt = token
                receiptLocal = local
                // 局域网直传在 filefinish 时已落盘，立即查询 fileinfo 拿到实际文件名；
                // 学校中转要等白板领取，先提示等待，再由「查看保存状态」或自动轮询更新。
                await refreshReceipt(token, local: local)
                if !local { pollReceipt(token) }
            } catch {
                tone = Task.isCancelled ? .progress : .error
                note = Task.isCancelled ? boardString("发送已停止。") : error.localizedDescription
                if let id, local || Task.isCancelled {
                    let useLocal = local
                    let cancel = Task { try? await board.classroomFile(room, "filecancel", id, local: useLocal) }
                    _ = await cancel.value
                }
            }
        }
    }

    /// 查询保存回执并更新提示，返回是否已有最终结果。新版白板/服务端支持 fileinfo（带文件名或失败原因），
    /// 旧版返回 404/400 时退回 filestatus，只显示保存与否。
    @discardableResult
    private func refreshReceipt(_ id: String, local: Bool) async -> Bool {
        var state = "", detail = ""
        do {
            let info = try await board.classroomFile(room, "fileinfo", id, local: local)
            let parts = info.split(separator: "\n", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
            state = parts.first ?? ""
            detail = parts.count > 1 ? parts[1] : ""
        } catch {
            do { state = try await board.classroomFile(room, "filestatus", id, local: local) }
            catch { tone = .error; note = error.localizedDescription; return false }
        }
        guard receipt == id else { return true }
        switch state {
        case "saved":
            tone = .success
            note = detail.isEmpty ? boardString("文件已保存到白板的下载文件夹。")
                : boardString("已保存到白板：下载\\%@", detail)
            return true
        case "failed":
            tone = .error
            let reason: String
            switch detail {
            case "disk-full": reason = boardString("白板磁盘空间不足。")
            case "denied": reason = boardString("白板没有下载文件夹的写入权限，或同名文件被占用。")
            case "name": reason = boardString("文件名无效，Windows 不允许保存。")
            case "write": reason = boardString("写入文件时出错。")
            default: reason = boardString("请检查磁盘空间和文件夹权限。")
            }
            note = boardString("白板未能保存文件：%@", reason)
            return true
        default:
            tone = .progress
            note = boardString("文件已上传，等待白板保存。")
            return false
        }
    }

    /// 学校中转时白板每隔几秒领取一次文件：最多轮询约 2 分钟，离开页面或换了新回执即停止。
    private func pollReceipt(_ id: String) {
        pollTask?.cancel()
        pollTask = Task {
            for _ in 0..<40 {
                try? await Task.sleep(nanoseconds: 3_000_000_000)
                guard !Task.isCancelled, receipt == id, upload == nil else { return }
                if await refreshReceipt(id, local: false) { return }
            }
        }
    }

    var body: some View {
        if let pendingURL = sharedItem.stagedFileURL {
            Section(boardString("已接收的分享文件")) {
                Label(pendingURL.lastPathComponent, systemImage: "doc.fill")
                    .font(.headline)
                BoardRowButton(boardString("发送到当前教室白板")) {
                    review(pendingURL, source: .shared)
                }
                .disabled(upload != nil || preparing != nil)
                BoardRowButton(boardString("取消分享文件"), role: .destructive) {
                    sharedItem.replaceStagedFile(with: nil)
                }
                .disabled(upload != nil)
            }
        }
        Section(boardString("发送文件到白板")) {
            Text(boardString("文件会保存到当前教室白板的 Windows 下载文件夹。局域网直传最多 2048 MiB，学校服务器中转最多 512 MiB。"))
                .font(.footnote).foregroundStyle(.secondary)
            BoardRowButton(action: { importing = true }) {
                Label(boardString("选择文件"), systemImage: "doc.badge.plus")
            }
            .disabled(upload != nil || preparing != nil || checking)
            // 相册用 PhotosPicker 视图自行呈现：之前在 Form 的 Section 上同时挂 fileImporter、
            // photosPicker(isPresented:) 和 alert，行刷新时呈现状态被重置，相册会一弹出就收回，需要点第二次。
            PhotosPicker(selection: $picked, matching: .any(of: [.images, .videos]), preferredItemEncoding: .current) {
                Label(boardString("从相册选照片或视频"), systemImage: "photo.on.rectangle")
            }
            .buttonStyle(BoardPressStyle(.row)).listRowInsets(EdgeInsets())
            .disabled(upload != nil || preparing != nil || checking)
            if upload != nil {
                BoardRowButton(boardString("停止上传"), role: .cancel) { upload?.cancel() }
            }
            if let receipt {
                BoardRowButton(boardString("查看保存状态")) {
                    checking = true
                    Task {
                        defer { checking = false }
                        await refreshReceipt(receipt, local: receiptLocal)
                    }
                }.disabled(checking || upload != nil)
            }
            if !note.isEmpty { Text(note).font(.footnote).foregroundStyle(tone.color(scheme)) }
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.data]) { result in
            do { review(try result.get(), source: .files) }
            catch { tone = .error; note = error.localizedDescription }
        }
        .alert(item: $draft, content: confirmation)
        .onChange(of: picked) { item in
            guard let item else { return }
            picked = nil
            tone = .progress
            note = boardString("正在从相册准备文件…")
            preparing = Task {
                defer { preparing = nil }
                do {
                    guard let media = try await item.loadTransferable(type: ClassroomAlbumFile.self) else {
                        throw BoardError(boardString("无法读取相册中的文件。"))
                    }
                    if Task.isCancelled {
                        try? FileManager.default.removeItem(at: media.url.deletingLastPathComponent())
                    } else { review(media.url, source: .album) }
                } catch {
                    if !Task.isCancelled { tone = .error; note = error.localizedDescription }
                }
            }
        }
        .onDisappear {
            preparing?.cancel()
            upload?.cancel()
            pollTask?.cancel()
            if let draft { discardAlbum(draft.url, source: draft.source); self.draft = nil }
        }
    }
}

@MainActor struct MediaPanel: View {
    @Environment(\.boardFamily) private var boardFamily
    @Environment(\.colorScheme) private var colorScheme
    @ObservedObject var board: BoardControl
    let room: Connection
    @Binding var photo: Data?
    @Binding var sound: Data?
    @Binding var recordings: [VoiceClip]
    @Binding var selectedRecording: UUID?
    @Environment(\.scenePhase) private var phase
    private let playbackClock = Timer.publish(every: 0.2, on: .main, in: .common).autoconnect()
    @State private var pictures: [Data] = []
    @State private var selected = Set<Int>()
    @State private var picked: PhotosPickerItem?
    @State private var camera = false
    @State private var importing = false
    @State private var importingAudio = false
    @State private var exporting = false
    @State private var player: AVAudioPlayer?
    @State private var playbackProgress = 0.0
    private var currentRecording: VoiceClip? { recordings.first { $0.id == selectedRecording } }
    @StateObject private var live = SpeechSession()
    @State private var busy = false
    @State private var note = "" { didSet { noteTone = .progress } }
    @State private var noteTone: BoardNoticeTone = .progress
    @AppStorage("teacher.media.page") private var lastMediaPage = 0
    private var page: Int { lastMediaPage }
    @State private var confirmClearWhiteboard = false
    @State private var showPhotoAdjustment = false
    var body: some View {
        Form {
            Picker(boardString("素材类型"),selection: Binding(get: { page }, set: { lastMediaPage = $0 })) {
                Text(boardString("图片")).tag(0)
                Text(boardString("语音")).tag(1)
                Text(boardString("文件")).tag(2)
            }.pickerStyle(.segmented)
            if !note.isEmpty { Text(note).font(.callout).foregroundStyle(noteTone.color(colorScheme)) }
            if !live.note.isEmpty { Text(live.note).font(.footnote).foregroundStyle(.secondary) }
            if page == 2 {
                ClassroomFileDelivery(board: board, room: room).id(room.base)
            } else {
                if room.base.scheme == "https" { InlineBoard(board: board, room: room, active: !showPhotoAdjustment).id(page) }
                if page == 0 { pictureControls } else { audioControls }
                if room.base.scheme == "https" { Section(boardString("投递")) { ExpiryPicker(value: $board.expiry) } }
            }
        }
        .boardForm()
        .safeAreaInset(edge: .bottom, spacing: 0) {
            if page == 0 || page == 1 {
                mediaSendBar
            }
        }
        .sheet(isPresented: $showPhotoAdjustment) { BoardPhotoPanel(board: board, room: room, live: live) }
        .confirmationDialog(boardString("清空白板上已收到的图片？"), isPresented: $confirmClearWhiteboard) {
            Button(boardString("清空白板图片"), role: .destructive) { scene("J") }
        } message: { Text(boardString("将退出当前图片展示，并删除白板本次会话接收的图片。")) }
        .onChange(of: page) { next in
            stopPreview(); note = ""
            if next == 2 { live.stop() }
        }
        .onDisappear { stopPreview(); if !showPhotoAdjustment { live.stop() } }
        .onChange(of: phase) { state in
            if state != .active { stopPreview() }
            if state == .background { live.stop() }
        }
        .onReceive(NotificationCenter.default.publisher(for: AVAudioSession.interruptionNotification)) { _ in live.stop() }
        .onReceive(playbackClock) { _ in
            guard let player else { return }
            if player.isPlaying && player.duration > 0 {
                playbackProgress = player.currentTime / player.duration
            } else { stopPreview() }
        }
        .sheet(isPresented: $camera) {
            NativeCamera { image in
                camera = false
                if let image, let data = image.jpegData(compressionQuality: 0.9) { loadPhoto(data) }
            }
        }
        .onChange(of: picked) { item in
            guard let item else { return }
            Task {
                do {
                    guard let bytes = try await item.loadTransferable(type: Data.self) else { throw BoardError(boardString("无法读取照片。")) }
                    if item == picked { loadPhoto(bytes) }
                } catch { note = error.localizedDescription }
            }
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: importingAudio ? [.audio] : [.image]) { result in
            do {
                let url = try result.get(), audio = importingAudio
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                if audio { useAudio(try MediaFile.wave(url)); note = boardString("音频已准备，可试听或发送。") }
                else {
                    guard let src = CGImageSourceCreateWithURL(url as CFURL, nil) else { throw BoardError(boardString("无法读取图片。")) }
                    photo = try MediaFile.jpeg(src); note = boardString("图片已准备。")
                }
            } catch { note = error.localizedDescription }
        }
        .fileExporter(isPresented: $exporting, document: WaveDocument(data: sound ?? Data()), contentType: .wav, defaultFilename: currentRecording?.name ?? boardString("课堂语音")) { result in
            do { _ = try result.get(); note = boardString("录音已保存。") } catch { note = error.localizedDescription }
        }
    }
    // 发送前将本机待发照片/图片旋转 90° 并重新编码为 JPEG。
    private func rotateLocalPhoto(clockwise: Bool) {
        guard let data = photo, let image = UIImage(data: data) else { return }
        let size = CGSize(width: image.size.height, height: image.size.width)
        guard size.width > 0, size.height > 0 else { return }
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        format.opaque = true
        let rotated = UIGraphicsImageRenderer(size: size, format: format).image { ctx in
            UIColor.white.setFill()
            ctx.fill(CGRect(origin: .zero, size: size))
            ctx.cgContext.translateBy(x: size.width / 2, y: size.height / 2)
            ctx.cgContext.rotate(by: clockwise ? .pi / 2 : -.pi / 2)
            image.draw(in: CGRect(x: -image.size.width / 2, y: -image.size.height / 2,
                                  width: image.size.width, height: image.size.height))
        }
        if let jpeg = rotated.jpegData(compressionQuality: 0.90) {
            photo = jpeg
        }
    }
    @ViewBuilder var pictureControls: some View {
        Section(boardString("图片")) {
            HStack(spacing: 8) {
                VStack(alignment: .leading, spacing: 0) {
                    PhotosPicker(selection: $picked, matching: .images) { Label(boardString("从相册选择"), systemImage:"photo.on.rectangle") }
                        .buttonStyle(BoardPressStyle(.row))
                    BoardRowButton { camera = true } label: { Label(boardString("拍照"),systemImage:"camera") }
                        .disabled(!UIImagePickerController.isSourceTypeAvailable(.camera))
                    BoardRowButton { importingAudio = false; importing = true } label: { Label(boardString("从文件选择"),systemImage:"folder") }
                }
                Divider()
                LiveSpeechButton(board: board, room: room, live: live, iconOnly: false, beforeStart: stopPreview)
                    .frame(width: 112)
            }.listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 12))
            if let photo, let image = UIImage(data: photo) {
                Image(uiImage: image).resizable().scaledToFit().frame(maxHeight: 180)
                HStack(spacing: 10) {
                    Button { rotateLocalPhoto(clockwise: false) } label: {
                        Label(boardString("左旋"), systemImage: "rotate.left").frame(maxWidth: .infinity)
                    }.buttonStyle(BoardPressStyle(.bordered))
                    Button { rotateLocalPhoto(clockwise: true) } label: {
                        Label(boardString("右旋"), systemImage: "rotate.right").frame(maxWidth: .infinity)
                    }.buttonStyle(BoardPressStyle(.bordered))
                }
                BoardRowButton(boardString("加入并排展示组")) {
                    guard pictures.count<9 else { note=boardString("每组最多 9 张");return }
                    selected.insert(pictures.count);pictures.append(photo)
                }
                BoardRowButton(role: .destructive) {
                    self.photo = nil
                    picked = nil
                    note = ""
                } label: { Label(boardString("删除当前本机图片"), systemImage: "trash") }
            }
            if !pictures.isEmpty {
                ForEach(pictures.indices,id:\.self) { i in
                    Toggle(isOn:Binding(get:{selected.contains(i)},set:{ on in
                        if on {selected.insert(i)}else{selected.remove(i)}
                    })) { HStack {
                        if let im=UIImage(data:pictures[i]) { Image(uiImage:im).resizable().scaledToFit().frame(width:56,height:40) }
                        Text(boardString("图片 ")+String(i+1))
                    }}
                }
                .onDelete { offsets in
                    let kept = pictures.indices.filter { !offsets.contains($0) }
                    let checked = Set(kept.enumerated().filter { selected.contains($0.element) }.map { $0.offset })
                    pictures = kept.map { pictures[$0] }
                    selected = checked
                }
                BoardRowButton(boardString("展示勾选图片")) {
                    let items=selected.sorted().map { pictures[$0] }
                    guard !items.isEmpty else {send("hide",Data());return}
                    let cols=Int(ceil(sqrt(Double(items.count)))),rows=(items.count+cols-1)/cols
                    let size=CGSize(width:1920,height:1080)
                    let format=UIGraphicsImageRendererFormat();format.scale=1;format.opaque=true
                    let sheet=UIGraphicsImageRenderer(size:size,format:format).image { ctx in
                        UIColor.black.setFill();ctx.fill(CGRect(origin:.zero,size:size))
                        let w=size.width/CGFloat(cols),h=size.height/CGFloat(rows)
                        for (i,data) in items.enumerated() {
                            guard let img=UIImage(data:data) else {continue}
                            let f=min((w-8)/img.size.width,(h-8)/img.size.height)
                            let width=img.size.width*f,height=img.size.height*f
                            img.draw(in:CGRect(x:CGFloat(i%cols)*w+(w-width)/2,y:CGFloat(i/cols)*h+(h-height)/2,width:width,height:height))
                        }
                    }
                    if let data=sheet.jpegData(compressionQuality:0.86){send("photo",data)}
                }.disabled(live.active)
                BoardRowButton(boardString("逐张发送，白板可点编号选图")){
                    let items=selected.sorted().map{ pictures[$0] }
                    busy=true;Task {defer{busy=false};do{for item in items{try await board.deliver(room,"photo",item)};note=boardString("图片已发送。")}catch{note=error.localizedDescription}}
                }.disabled(selected.isEmpty||busy||live.active)
                BoardRowButton(boardString("清空本机图片组")){selected.removeAll();pictures.removeAll()}
            }
            BoardRowButton(boardString("清空白板图片"), role: .destructive) { confirmClearWhiteboard = true }
        }.disabled(busy)
    }
    @ViewBuilder var audioControls: some View {
        Section(boardString("录制与选取")) {
            VoiceComposer(board: board, room: room, live: live, beforeRecord: stopPreview) { clip in
                recordings.insert(clip, at: 0)
                if recordings.count > 8 { recordings.removeLast() }
                useAudio(clip.data, recording: clip.id)
            }
            BoardRowButton(boardString("选择本地音频（最多 10 分钟）")) { importingAudio = true; importing = true }
                .disabled(live.active)
        }.disabled(busy)
        if !recordings.isEmpty {
            Section(boardString("本次会话的录音")) {
                ForEach(recordings) { clip in
                    Button {
                        useAudio(clip.data, recording: clip.id)
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 4) {
                                Text(clip.name + ".wav").font(.subheadline.weight(.medium))
                                Text(clip.recordedAt.formatted(date: .abbreviated, time: .standard) + " · " + clip.duration)
                                    .font(.caption).foregroundStyle(.secondary).monospacedDigit()
                            }
                            Spacer()
                            if selectedRecording == clip.id { Image(systemName: "checkmark.circle.fill") }
                        }
                    }
                    .accessibilityAddTraits(selectedRecording == clip.id ? [.isSelected] : [])
                    .swipeActions(allowsFullSwipe: false) {
                        Button(role: .destructive) { deleteRecording(clip.id) } label: { Label(boardString("删除录音"), systemImage: "trash") }
                    }
                    .contextMenu {
                        Button(boardString("删除录音"), role: .destructive) { deleteRecording(clip.id) }
                    }
                }
            }.disabled(busy)
        }
        Section(boardString("语音播放")) {
            if let sound {
                Button {
                    if player != nil { stopPreview(); return }
                    do {
                        let preview = try AVAudioPlayer(data: sound)
                        try AVAudioSession.sharedInstance().setCategory(.playback, mode: .default)
                        guard preview.play() else { throw BoardError(boardString("无法试听。")) }
                        player = preview
                    } catch { note = boardString("无法试听。") }
                } label: {
                    Label(player == nil ? boardString("试听") : boardString("正在播放 · 停止"), systemImage: player == nil ? "play.fill" : "stop.fill")
                        .frame(maxWidth: .infinity, minHeight: 32)
                }
                .buttonStyle(player == nil ? BoardPressStyle(.bordered) : BoardPressStyle(.prominent))
                .tint(player == nil ? boardFamily.tint(colorScheme) : boardFamily.action)
                if player != nil {
                    ProgressView(value: playbackProgress).accessibilityLabel(boardString("试听进度"))
                }
                BoardRowButton(boardString("保存 WAV 到文件")) { exporting = true }
                if selectedRecording == nil {
                    BoardRowButton(boardString("移除当前本地音频"), role: .destructive) { stopPreview(); self.sound = nil }
                }
                BoardRowButton(boardString("在当前图片上播放讲解")) { send("scene", Data("V0".utf8) + sound) }
            }
            LocalShelf(kind:boardString("语音"),current:{
                guard let sound else {throw BoardError(boardString("请先选择或录制语音。"))};return sound
            },choose:{ data in useAudio(data) })
            BoardRowButton(boardString("停止讲解声音")) { scene("S") }
        }.disabled(busy || live.active)

    }
    private var mediaSendBar: some View {
        VStack(spacing: 6) {
            if page == 0 {
                Button { showPhotoAdjustment = true } label: {
                    Label(boardString("调整白板图片"), systemImage: "arrow.up.and.down.and.arrow.left.and.right")
                        .frame(maxWidth: .infinity)
                }.buttonStyle(BoardPressStyle(.bordered)).disabled(busy || board.busy)
            }
            HStack(spacing: 10) {
                Button {
                    let media = page == 0 ? photo : sound
                    if let media { send(page == 0 ? "photo" : "audio", media) }
                } label: {
                    Label(page == 0 ? boardString("发送图片") : boardString("发送语音"), systemImage: "paperplane.fill")
                        .font(.headline).frame(maxWidth: .infinity, minHeight: 36)
                }
                .buttonStyle(BoardPressStyle(.prominent)).tint(boardFamily.action)
                .disabled(busy || board.busy || live.active || (page == 0 ? photo : sound) == nil)
                StopDisplayButton { live.stop(); send("hide", Data()) }.disabled(busy || board.busy)
            }
        }
        .padding(.horizontal, 16).padding(.vertical, 6)
        .background { BoardActionBar() }
    }

    private func deleteRecording(_ id: UUID) {
        if selectedRecording == id {
            stopPreview()
            selectedRecording = nil
            sound = nil
        }
        recordings.removeAll { $0.id == id }
    }

    private func stopPreview() {
        player?.stop()
        player = nil
        playbackProgress = 0
    }

    private func useAudio(_ data: Data, recording: UUID? = nil) {
        guard data.count <= MediaFile.maxVoiceBytes + 44 else {
            note = boardString("本地语音不能超过 10 分钟。"); return
        }
        stopPreview()
        sound = data
        selectedRecording = recording
    }

    func loadPhoto(_ data: Data) {
        do {
            guard let src = CGImageSourceCreateWithData(data as CFData, nil) else { throw BoardError(boardString("无法读取图片。")) }
            photo = try MediaFile.jpeg(src); note = boardString("图片已准备。")
        } catch { note = error.localizedDescription }
    }
    func scene(_ command: String) { send("scene", Data(command.utf8)) }
    func send(_ action: String, _ payload: Data) {
        guard !busy else { return }
        busy = true; stopPreview(); note = boardString("正在发送…")
        Task {
            defer { busy = false }
            do {
                if action == "audio" || action == "photo" { note = try await board.submit(room,action:action,payload:payload) }
                else { try await board.deliver(room,action,payload); note = boardString("白板已确认。") }
                if note != boardString("已加入有效期队列。") { noteTone = .success }
            } catch { note = error.localizedDescription; noteTone = .error }
        }
    }
}
