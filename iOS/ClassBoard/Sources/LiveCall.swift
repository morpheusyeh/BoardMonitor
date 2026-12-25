// 实时讲话、双路监听和通话共享系统音频会话。离开通话时释放引擎、摄像头和信令任务。
import SwiftUI
import Combine
import UIKit
import AVFoundation
import Speech
import WebRTC

@MainActor final class SpeechSession: ObservableObject {
    @Published var active = false
    @Published var note = ""
    private var job: Task<Void,Never>?
    private var closeInput: (() -> Void)?
    private let audioOwner = UUID()
    // 重建与发送使用相同的终止条件，配对失效和免打扰时及时释放麦克风。
    private func terminalSpeechError(_ error: Error) -> Bool {
        let msg = error.localizedDescription
        return msg == boardString("登录失效或教室授权已撤销，请重新登录。") ||
            msg == boardString("接收端的配对已失效，请重新配对。") ||
            msg == boardString("教室处于免打扰时段。") ||
            msg == boardString("连接白板被拒绝，请检查密码或密钥。")
    }
    func stop() {
        job?.cancel()
        closeInput?()
    }
    func start(_ board: BoardControl, room: Connection) {
        guard job == nil else { return }
        active = true; note = boardString("正在连接白板…")
        job = Task {
            let session = AVAudioSession.sharedInstance()
            let engine = AVAudioEngine()
            var id = String(UUID().uuidString.replacingOccurrences(of:"-",with:"").lowercased().prefix(16))
            var opened = false, tap = false, configured = false
            do {
                let allowed: Bool = await withCheckedContinuation { continuation in
                    session.requestRecordPermission { continuation.resume(returning:$0) }
                }
                try Task.checkCancellation()
                guard allowed else { throw BoardError(boardString("请允许使用 iPhone 麦克风。")) }
                TeacherDictation.claimAudio(audioOwner)
                try session.setCategory(.playAndRecord, mode:.default, options:[.defaultToSpeaker])
                try session.setActive(true); configured = true
                let input = engine.inputNode, format = input.outputFormat(forBus:0)
                guard format.sampleRate >= 16000, format.channelCount > 0, format.commonFormat == .pcmFormatFloat32, !format.isInterleaved else { throw BoardError(boardString("麦克风格式不支持。")) }
                try await board.deliver(room,"scene",Data(("B0" + id).utf8))
                opened = true
                try Task.checkCancellation()
                let packetizer = SpeechPackets()
                typealias Stream = AsyncThrowingStream<Data,Error>
                // Keep recent speech if image traffic briefly delays a send.
                let stream = Stream(bufferingPolicy: .bufferingNewest(3)) { continuation in
                    self.closeInput = { continuation.finish() }
                    input.installTap(onBus:0, bufferSize:2048, format:format) { buffer,_ in
                        packetizer.consume(buffer, rate:format.sampleRate) { data in
                            _ = continuation.yield(data)
                        }
                    }
                }
                let ch = room.base.scheme == "https" ? boardString("HTTPS 单向通道") : boardString("局域网 HTTP 单向通道")
                tap = true; try engine.start(); note = boardString("[%@] 正在把 iPhone 麦克风声音传到白板。", ch)
                var consecutiveFailures = 0
                for try await data in stream {
                    try Task.checkCancellation()
                    do {
                        _ = try await board.call(room,"scene",payload:Data(("C"+id).utf8)+data)
                        if consecutiveFailures > 0 {
                            consecutiveFailures = 0
                            note = boardString("[%@] 正在把 iPhone 麦克风声音传到白板。", ch)
                        }
                    } catch {
                        try Task.checkCancellation()
                        if terminalSpeechError(error) { throw error }
                        consecutiveFailures += 1
                        if consecutiveFailures > 8 { throw error }
                        // 白板页面变化（409）或短时抖动时自动重建讲话通道，不中断麦克风采集。
                        note = boardString("画面已变化，正在自动重连…")
                        let backoffNs: UInt64 = consecutiveFailures <= 2 ? 400_000_000 : (consecutiveFailures <= 4 ? 800_000_000 : 1_500_000_000)
                        try await Task.sleep(nanoseconds: backoffNs)
                        try Task.checkCancellation()
                        let nextId = String(UUID().uuidString.replacingOccurrences(of:"-",with:"").lowercased().prefix(16))
                        do {
                            try await board.deliver(room,"scene",Data(("B0" + nextId).utf8))
                            id = nextId
                            // 重建成功不代表音频送达，由下一次 C 包成功清零。
                        } catch {
                            try Task.checkCancellation()
                            if terminalSpeechError(error) || consecutiveFailures >= 8 { throw error }
                        }
                    }
                }
                note = boardString("实时讲话已结束。")
            } catch { note = Task.isCancelled ? boardString("实时讲话已结束。") : error.localizedDescription }
            if tap { engine.inputNode.removeTap(onBus:0) }
            engine.stop(); closeInput = nil
            _ = TeacherDictation.releaseAudio(audioOwner)
            if configured { try? session.setActive(false,options:.notifyOthersOnDeactivation) }
            if opened {
                let ending = Task { @MainActor in try await board.call(room,"scene","E"+id) }
                do { _ = try await ending.value } catch { note += boardString(" 白板结束确认未收到。") }
            }
            job = nil; active = false
        }
    }
}
@MainActor struct LiveSpeechButton: View {
    @ObservedObject var board: BoardControl
    let room: Connection
    @ObservedObject var live: SpeechSession
    let iconOnly: Bool
    let beforeStart: () -> Void

    var body: some View {
        let title = live.active ? boardString("结束讲话") : boardString("开始实时讲话")
        Button {
            if live.active { live.stop() }
            else { beforeStart(); live.start(board, room: room) }
        } label: {
            VStack(spacing: 8) {
                Image(systemName: live.active ? "stop.circle.fill" : "mic.fill")
                    .font(iconOnly ? .title3 : .title)
                if !iconOnly {
                    Text(title).font(.subheadline.weight(.semibold))
                        .multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
                }
            }.frame(maxWidth: .infinity, minHeight: iconOnly ? 36 : 112)
        }
        .buttonStyle(BoardPressStyle(live.active ? .prominent : .bordered))
        .tint(live.active ? Color.red : Color.accentColor)
        .accessibilityLabel(title)
        .disabled(board.busy && !live.active)
    }
}

@MainActor final class BoardListening: ObservableObject {
    @Published private(set) var mask = 0
    @Published private(set) var status = ""
    private let engine = AVAudioEngine()
    private let player = AVAudioPlayerNode()
    private let format = AVAudioFormat(commonFormat: .pcmFormatFloat32, sampleRate: 16000, channels: 1, interleaved: false)!
    private var worker: Task<Void, Never>?
    private var cycle = 0
    private var playbackGeneration = 0
    private var queuedSamples = 0
    private var audioActive = false
    private var prebufferSamples = 4800  // 300 ms of 16 kHz audio
    private var prebufferDeadline: Task<Void, Never>?


    func toggle(_ source: Int, board: BoardControl, room: Connection) {
        mask ^= source
        status = ""
        if mask == 0 {
            stop()
        } else {
            resetPlayback()
            start(board: board, room: room)
        }
    }

    func stop() {
        mask = 0
        cycle += 1
        resetPlayback()
        if audioActive {
            engine.stop()
            try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
            audioActive = false
        }
    }

    private func start(board: BoardControl, room: Connection) {
        guard worker == nil else { return }
        let generation = cycle
        worker = Task {
            var requestedAudio = false
            do {
                if generation == cycle, mask != 0 {
                    try startPlayback()
                    var reconnectAt: TimeInterval?
                    while generation == cycle, mask != 0 {
                        let requested = mask
                        requestedAudio = true
                        let started = ProcessInfo.processInfo.systemUptime
                        let reply: String
                        do {
                            reply = try await board.call(room, "plan", "audmon|\(requested)", observing: true)
                            reconnectAt = nil
                            status = ""
                        } catch {
                            if generation != cycle { break }
                            let tick = ProcessInfo.processInfo.systemUptime
                            if reconnectAt == nil {
                                reconnectAt = tick
                                resetPlayback()
                            }
                            guard tick - (reconnectAt ?? tick) < 45 else { throw error }
                            status = boardString("正在恢复白板声音…")
                            try await Task.sleep(nanoseconds: 1_000_000_000)
                            continue
                        }
                        guard generation == cycle else { break }
                        guard requested == mask else { continue }
                        guard reply.hasPrefix("A1|") else { throw BoardError(boardString("请更新白板端和学校服务器以启用声音监听。")) }
                        if reply == "A1|stopped" { throw BoardError(boardString("白板声音监听已停止。")) }
                        if reply.count > 3 {
                            guard let pcm = Data(base64Encoded: String(reply.dropFirst(3))),
                                  pcm.count <= 32000, pcm.count.isMultiple(of: 2) else {
                                throw BoardError(boardString("白板返回的音频格式无效。"))
                            }
                            play(pcm)
                        }
                        // Count network time toward the polling interval.
                        let interval: TimeInterval = reply == "A1|" ? 0.12 : 0.10
                        let remaining = interval - (ProcessInfo.processInfo.systemUptime - started)
                        if remaining > 0 {
                            try await Task.sleep(nanoseconds: UInt64(remaining * 1_000_000_000))
                        }
                    }
                }
            } catch {
                if generation == cycle {
                    status = error.localizedDescription
                    stop()
                }
            }
            if requestedAudio { _ = try? await board.call(room, "plan", "audmon|0", observing: true) }
            worker = nil
            if mask != 0 { start(board: board, room: room) }
        }
    }

    private func startPlayback() throws {
        let session = AVAudioSession.sharedInstance()
        try session.setCategory(.playback, mode: .default)
        try session.setActive(true)
        audioActive = true
        if player.engine == nil {
            engine.attach(player)
            engine.connect(player, to: engine.mainMixerNode, format: format)
        }
        try engine.start()
    }

    private func resetPlayback() {
        playbackGeneration += 1
        queuedSamples = 0
        prebufferDeadline?.cancel()
        prebufferDeadline = nil
        prebufferSamples = 4800
        if player.engine != nil { player.stop() }
    }

    private func beginBufferedPlayback() {
        prebufferDeadline?.cancel()
        prebufferDeadline = nil
        guard audioActive, queuedSamples > 0, !player.isPlaying else { return }
        player.play()
    }

    private func play(_ pcm: Data) {
        guard let buffer = makeVoicePCMBuffer(pcm, format: format) else { return }
        // Cap accumulated latency after a long suspension without flushing on normal bursts.
        if queuedSamples + Int(buffer.frameLength) > 40000 { resetPlayback() }
        schedule(buffer)
        guard !player.isPlaying else { return }
        if queuedSamples >= prebufferSamples {
            beginBufferedPlayback()
        } else if prebufferDeadline == nil {
            // Play short sounds even if capture goes idle or the next network request stalls.
            let delay = UInt64(prebufferSamples) * 1_000_000_000 / 16000
            prebufferDeadline = Task {
                do { try await Task.sleep(nanoseconds: delay) } catch { return }
                beginBufferedPlayback()
            }
        }
    }

    private func schedule(_ buffer: AVAudioPCMBuffer) {
        let generation = playbackGeneration
        let count = Int(buffer.frameLength)
        queuedSamples += count
        player.scheduleBuffer(buffer, completionCallbackType: .dataPlayedBack) { _ in
            Task { @MainActor [weak self] in
                guard let self, self.playbackGeneration == generation else { return }
                self.queuedSamples = max(0, self.queuedSamples - count)
                if self.queuedSamples == 0 && self.player.isPlaying {
                    self.player.pause()
                    self.prebufferSamples = min(12800, self.prebufferSamples + 1600)
                }
            }
        }
    }
}

// 内嵌操作栏优先显示完整标题，空间不足时依次省略图标或仅显示图标，保留朗读名称。
struct BoardToolLabel: View {
    let title: String
    let icon: String

    var body: some View {
        ViewThatFits(in: .horizontal) {
            Label(title, systemImage: icon).fixedSize()
            Text(title).fixedSize()
            Image(systemName: icon).font(.system(size: 19, weight: .medium))
        }
        .frame(maxWidth: .infinity)
        .accessibilityLabel(Text(title))
    }
}

@MainActor struct BoardListeningControls: View {
    @ObservedObject var listening: BoardListening
    let board: BoardControl
    let room: Connection
    var expanded = false

    var body: some View {
        HStack(spacing: 8) {
            sourceButton(boardString("电脑声音"), icon: "speaker.wave.2", source: 1)
            sourceButton(boardString("教室麦克风"), icon: "mic", source: 2)
        }
        .controlSize(.small)
    }

    private func sourceButton(_ title: String, icon: String, source: Int) -> some View {
        let enabled = listening.mask & source != 0
        return Button { listening.toggle(source, board: board, room: room) } label: {
            if expanded {
                BoardToolLabel(title: title, icon: enabled ? icon + ".fill" : icon)
            } else {
                Label(title, systemImage: enabled ? icon + ".fill" : icon)
            }
        }
        .buttonStyle(BoardPressStyle(enabled || !expanded ? .prominent : .bordered))
        .tint(enabled ? BoardPalette.active : (expanded ? Color.primary : Color(uiColor: .darkGray)))
        .accessibilityAddTraits(enabled ? .isSelected : [])
        .accessibilityValue(enabled ? boardString("开") : boardString("关"))
    }
}

// 手动选择只作用于本次视频画面。自动模式仍先显示 HTTPS，再协商 WebRTC。
enum VideoRoute: String, CaseIterable {
    case automatic, https, webRTC
    // 仅视频允许覆盖选择，语音通话沿用原来的自动协商。
    func resolved(video: Bool) -> VideoRoute { video ? self : .automatic }
    var usesHTTPS: Bool { self != .webRTC }
    var negotiatesRTC: Bool { self != .https }
    var title: String {
        switch self {
        case .automatic: return boardString("自动")
        case .https: return "HTTPS"
        case .webRTC: return "WebRTC"
        }
    }
}

@MainActor final class NativeCall: ObservableObject {
    @Published private(set) var active = false
    @Published private(set) var microphone = false
    @Published private(set) var frame: UIImage?
    // 播放静音仅保存在本机。创建播放器前恢复，不改变麦克风权限或白板音量。
    private static let muteKey = "ClassBoard.call.outputMuted"
    @Published private(set) var outputMuted = UserDefaults.standard.bool(forKey: NativeCall.muteKey)
    @Published private(set) var rtcVideo: RTCVideoTrack?
    @Published private(set) var status = ""
    private let network = URLSession(configuration: .ephemeral, delegate: NoRedirect(), delegateQueue: nil)
    private var engine = AVAudioEngine()
    private var player = AVAudioPlayerNode()
    private let format = AVAudioFormat(commonFormat: .pcmFormatFloat32, sampleRate: 16000, channels: 1, interleaved: false)!
    private let packets = CallMicrophonePackets()
    private var callTask: Task<Void, Never>?
    private let audioOwner = UUID()
    private var videoTask: Task<Void, Never>?
    private var queuedSamples = 0
    private var playbackGeneration = 0
    private var videoSession = false
    private var routeFailure: String?
    private var videoRoute: VideoRoute = .automatic
    @Published private(set) var videoSessionID: String?
    @Published private(set) var switchingRoute = false
    @Published private(set) var videoUnavailable = false
    private var ready = false
    private var micTap = false
    private var rtcConnected = false
    private var rtcAttempt = 0
    private var rtcTask: Task<Void, Never>?
    private var rtcConnection: RTCPeerConnection?
    private var rtcAudio: RTCAudioTrack?
    private var health: NativeVideoHealth?
    private static let rtcSSLInitialized: Void = { RTCInitializeSSL() }()
    var videoSize: CGSize? { frame?.size ?? health?.videoSize }
    private lazy var rtcFactory: RTCPeerConnectionFactory = {
        _ = Self.rtcSSLInitialized
        return RTCPeerConnectionFactory(encoderFactory: RTCDefaultVideoEncoderFactory(),
                                        decoderFactory: RTCDefaultVideoDecoderFactory())
    }()

    func toggleOutputMute() {
        outputMuted.toggle()
        UserDefaults.standard.set(outputMuted, forKey: Self.muteKey)
        applyOutputMute()
    }

    private func applyOutputMute() {
        player.volume = outputMuted ? 0 : 1
        for transceiver in rtcConnection?.transceivers ?? [] {
            if let track = transceiver.receiver.track as? RTCAudioTrack {
                track.isEnabled = !outputMuted
            }
        }
    }

    // 配置实时通话音频图；开启麦克风时先不启动引擎，待 inputNode 挂载 tap 后再启动，避免 iOS 返回 0 Hz 采样率。
    private func configurePlayback(recording: Bool, startEngine: Bool = true) throws {
        playbackGeneration += 1
        queuedSamples = 0
        if player.engine != nil { player.stop() }
        engine.stop()
        // A playback-only graph must not retain the previous microphone input node.
        engine = AVAudioEngine()
        player = AVAudioPlayerNode()
        let session = AVAudioSession.sharedInstance()
        if recording {
            try session.setCategory(.playAndRecord, mode: videoSession ? .default : .voiceChat,
                                    options: [.defaultToSpeaker, .allowBluetooth])
        } else {
            try session.setCategory(.playback, mode: .default)
        }
        try session.setActive(true)
        engine.attach(player)
        engine.connect(player, to: engine.mainMixerNode, format: format)
        player.volume = outputMuted ? 0 : 1
        if startEngine {
            try engine.start()
            player.play()
        }
    }

    func start(room: Connection, video: Bool, selected: VideoRoute = .automatic) {
        guard callTask == nil else { return }
        outputMuted = UserDefaults.standard.bool(forKey: Self.muteKey)
        let route = selected.resolved(video: video)
        routeFailure = nil
        videoUnavailable = false
        videoRoute = route
        TeacherDictation.claimAudio(audioOwner)
        active = true
        frame = nil
        status = boardString("正在连接教室…")
        callTask = Task {
            var id: String?
            do {
                videoSession = video
                try configurePlayback(recording: !video)
                let started = try await request(room, "start", body: Data((video ? "V" : "A").utf8))
                let sessionID = String(decoding: started ?? Data(), as: UTF8.self)
                guard sessionID.range(of: "^[a-f0-9]{32}$", options: .regularExpression) != nil else {
                    throw BoardError(boardString("服务器返回的通话会话无效。"))
                }
                id = sessionID
                try Task.checkCancellation()
                ready = true
                rtcAttempt = 0
                if video { videoSessionID = sessionID }
                RTCAudioSession.sharedInstance().useManualAudio = true
                RTCAudioSession.sharedInstance().isAudioEnabled = false
                if route.negotiatesRTC {
                    rtcTask = Task { await upgrade(room, id: sessionID, video: video) }
                }
                status = route == .webRTC ? boardString("正在连接 WebRTC…") :
                    (video ? boardString("HTTPS 视频通话中") : boardString("HTTPS 语音通话中"))
                if video {
                    videoTask = Task {
                        while !Task.isCancelled {
                            do {
                                if rtcConnected || !videoRoute.usesHTTPS {
                                    try await Task.sleep(nanoseconds: 200_000_000)
                                    continue
                                }
                                let began = DispatchTime.now().uptimeNanoseconds
                                guard let picture = try await request(room, "video", id: sessionID) else { return }
                                if !Task.isCancelled, videoRoute.usesHTTPS, !rtcConnected, !picture.isEmpty, let image = UIImage(data: picture) { frame = image }
                                // 请求与解码已占用帧间隔。长轮询返回后只短暂让出执行权。
                                let elapsed = DispatchTime.now().uptimeNanoseconds - began
                                try await Task.sleep(nanoseconds: elapsed < 45_000_000 ? 50_000_000 - elapsed : 5_000_000)
                            } catch {
                                if Task.isCancelled { return }
                                try? await Task.sleep(nanoseconds: 400_000_000)
                            }
                        }
                    }
                }
                var split = true
                while !Task.isCancelled {
                    if rtcConnected && !video {
                        _ = try await request(room, split ? "audio" : "media", id: sessionID, body: Data([0, 0]))
                        try await Task.sleep(nanoseconds: 900_000_000)
                        continue
                    }
                    let pcm = packets.take()
                    let payload = Data([UInt8(pcm.count >> 8), UInt8(pcm.count & 255)]) + pcm
                    var audio: Data?
                    if split { audio = try await request(room, "audio", id: sessionID, body: payload) }
                    if audio == nil {
                        split = false
                        videoTask?.cancel()
                        audio = try await request(room, "media", id: sessionID, body: payload)
                    }
                    guard let reply = audio else {
                        throw BoardError(boardString("通话已结束。"))
                    }
                    guard reply.count >= 3 else { throw BoardError(boardString("通话音频格式无效。")) }
                    let length = Int(reply[1]) * 256 + Int(reply[2])
                    guard length.isMultiple(of: 2), length <= reply.count - 3 else {
                        throw BoardError(boardString("通话音频格式无效。"))
                    }
                    if video || !rtcConnected, length > 0 { play(reply.subdata(in: 3..<(3 + length))) }
                    if videoRoute.usesHTTPS, !rtcConnected, video, !split, reply.count > 3 + length,
                       let image = UIImage(data: reply.subdata(in: (3 + length)..<reply.count)) { frame = image }
                    try await Task.sleep(nanoseconds: 90_000_000)
                }
            } catch {
                if !Task.isCancelled { status = error.localizedDescription }
            }
            if Task.isCancelled { status = routeFailure ?? boardString("通话已结束") }
            ready = false
            videoSessionID = nil
            videoUnavailable = false
            switchingRoute = false
            rtcTask?.cancel()
            closeRTC()
            _ = await rtcTask?.value
            rtcTask = nil
            RTCAudioSession.sharedInstance().useManualAudio = false
            videoTask?.cancel()
            videoTask = nil
            disableMicrophone()
            playbackGeneration += 1
            if player.engine != nil { player.stop() }
            engine.stop()
            queuedSamples = 0
            _ = TeacherDictation.releaseAudio(audioOwner)
            try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
            if let id {
                let end = Task { try? await request(room, "end", id: id) }
                _ = await end.value
            }
            frame = nil
            active = false
            callTask = nil
        }
    }

    // 切换画面时复用同一通话。先退出旧协商，再调整画面通道，HTTPS 音频与麦克风保持原状。
    func changeRoute(_ selected: VideoRoute, room: Connection) {
        guard ready, videoSession, let id = videoSessionID, !switchingRoute,
              videoRoute != selected else { return }
        // 已经有可用的 WebRTC 轨道时，只需调整断线策略，避免重新握手造成黑屏。
        if rtcConnected && selected.negotiatesRTC {
            videoRoute = selected
            frame = nil
            return
        }
        let previous = rtcTask
        let needsFallback = videoRoute.negotiatesRTC && selected == .https
        previous?.cancel()
        videoRoute = selected
        switchingRoute = true
        videoUnavailable = false
        rtcTask = Task {
            _ = await previous?.value
            guard ready, videoSessionID == id, !Task.isCancelled else { return }
            closeRTC()
            if needsFallback, rtcAttempt > 0, let payload = try? JSONEncoder().encode(NativeSignal(type: "fallback", attempt: rtcAttempt)) {
                do { _ = try await request(room, "signal", id: id, body: payload) }
                catch {
                    guard ready, !Task.isCancelled else { return }
                    routeFailure = boardString("画面通道切换失败，请重新连接。")
                    callTask?.cancel()
                    return
                }
            }
            guard ready, videoSessionID == id, !Task.isCancelled else { return }
            switchingRoute = false
            status = selected == .webRTC ? boardString("正在连接 WebRTC…") : boardString("HTTPS 视频通话中")
            if selected.negotiatesRTC { await upgrade(room, id: id, video: true) }
        }
    }

    func stop() { callTask?.cancel(); disableMicrophone() }

    func toggleMicrophone() async {
        if microphone {
            disableMicrophone()
            if videoSession { restoreMediaPlayback() }
            return
        }
        guard ready else { return }
        let allowed = await withCheckedContinuation { continuation in
            AVAudioSession.sharedInstance().requestRecordPermission { continuation.resume(returning: $0) }
        }
        guard ready, !microphone else { return }
        guard allowed else { status = boardString("请在 iPhone 设置中允许使用麦克风。"); return }
        if videoSession {
            do { try configurePlayback(recording: true, startEngine: false) }
            catch {
                status = boardString("无法启用麦克风。")
                restoreMediaPlayback()
                return
            }
        }
        enableMicrophone()
        if videoSession && !microphone { restoreMediaPlayback() }
    }

    private func restoreMediaPlayback() {
        do { try configurePlayback(recording: false) }
        catch { status = boardString("无法恢复媒体播放，请重新连接教室。") }
    }

    // 挂载输入 tap 前先停止 AVAudioEngine，确保 iOS 在 .playAndRecord 下正确初始化硬件 inputNode。
    private func enableMicrophone() {
        if rtcConnected && !videoSession {
            rtcAudio?.isEnabled = true
            microphone = true
            return
        }
        let wasRunning = engine.isRunning
        if wasRunning { engine.stop() }
        let input = engine.inputNode
        let inputFormat = input.outputFormat(forBus: 0)
        guard inputFormat.sampleRate >= 8000, inputFormat.channelCount > 0,
              inputFormat.commonFormat == .pcmFormatFloat32, !inputFormat.isInterleaved else {
            if wasRunning { try? engine.start(); player.play() }
            status = boardString("当前麦克风格式不可用。"); return
        }
        let packetizer = SpeechPackets(packetBytes: 3200)
        let queue = packets
        input.installTap(onBus: 0, bufferSize: 1024, format: inputFormat) { buffer, _ in
            packetizer.consume(buffer, rate: inputFormat.sampleRate) { queue.append($0) }
        }
        do {
            engine.prepare()
            try engine.start()
            player.play()
            micTap = true
            microphone = true
        } catch {
            input.removeTap(onBus: 0)
            status = boardString("无法启用麦克风。")
        }
    }

    private func disableMicrophone() {
        if micTap {
            engine.inputNode.removeTap(onBus: 0)
            micTap = false
        }
        rtcAudio?.isEnabled = false
        microphone = false
        _ = packets.take()
    }

    private enum NegotiationError: Error { case unavailable }

    private func upgrade(_ room: Connection, id: String, video: Bool) async {
        for attempt in 0..<3 {
            guard ready, !Task.isCancelled else { return }
            if attempt != 0 { try? await Task.sleep(nanoseconds: attempt == 1 ? 1_200_000_000 : 3_000_000_000) }
            guard ready, !Task.isCancelled else { return }
            // 切线时重试计数可归零，协商序号必须保持单调，防止迟到的应答被下一次握手采用。
            rtcAttempt += 1
            let sequence = rtcAttempt
            var unavailable = false
            do {
                let tracker = video ? NativeVideoHealth() : nil
                let (peer, track) = try await connectRTC(room, id: id, video: video, sequence: sequence, tracker: tracker)
                do {
                    try Task.checkCancellation()
                    if video && track == nil { throw BoardError(boardString("白板 WebRTC 视频不可用。")) }
                    let mic = microphone
                    if !video {
                        disableMicrophone()
                        playbackGeneration += 1
                        queuedSamples = 0
                        player.stop()
                        engine.stop()
                    }

                    if video, let track, let tracker {
                        // 建连完成后重置首帧等待起点，避免公网 TURN/信令耗时计入卡顿超时。
                        tracker.resetStart()
                        while !tracker.hasFrame {
                            try Task.checkCancellation()
                            guard ready, rtcConnection === peer, !tracker.stalled,
                                  peer.iceConnectionState != .failed, peer.iceConnectionState != .closed
                            else { throw URLError(.cannotConnectToHost) }
                            try await Task.sleep(nanoseconds: 50_000_000)
                        }
                        try Task.checkCancellation()
                        guard ready, rtcConnection === peer else { throw URLError(.cancelled) }
                        health = tracker
                        rtcVideo = track
                        frame = nil
                    }
                    applyOutputMute()
                    rtcConnected = true
                    if !video {
                        RTCAudioSession.sharedInstance().isAudioEnabled = true
                        if mic { enableMicrophone() }
                    }
                } catch {
                    if let track, let tracker, health !== tracker { track.remove(tracker) }
                    throw error
                }
                status = boardString("WebRTC 通话中")

                var disconnectedSince: Date?
                while ready && !Task.isCancelled {
                    let state = peer.iceConnectionState
                    if state == .failed || state == .closed || health?.stalled == true { break }
                    if state == .disconnected {
                        let now = Date()
                        if let since = disconnectedSince, now.timeIntervalSince(since) > 3.5 { break }
                        if disconnectedSince == nil { disconnectedSince = now }
                    } else { disconnectedSince = nil }
                    try await Task.sleep(nanoseconds: 400_000_000)
                }
            } catch NegotiationError.unavailable {
                // 白板缺少组件时继续 HTTPS，无需在同一轮自动连接中重复握手。
                unavailable = true
            } catch {
                if !ready || Task.isCancelled { return }
            }
            guard ready, !Task.isCancelled else { return }
            // 手动模式不悄悄回退到 HTTPS 画面，但仍允许在非不可用错误下完成最多 3 次重试。
            if videoRoute == .webRTC {
                closeRTC()
                frame = nil
                if let payload = try? JSONEncoder().encode(NativeSignal(type: "fallback", attempt: sequence)) {
                    _ = try? await request(room, "signal", id: id, body: payload)
                }
                if unavailable || attempt == 2 {
                    videoUnavailable = true
                    status = boardString("WebRTC 画面不可用，音频仍在通话。可切换为自动或 HTTPS。")
                    return
                }
                try? await Task.sleep(nanoseconds: 500_000_000)
                continue
            }
            let mic = microphone
            if rtcConnected && !video { disableMicrophone() }
            closeRTC()
            if !video && !engine.isRunning {
                do {
                    try AVAudioSession.sharedInstance().setActive(true)
                    try engine.start()
                    player.play()
                    if mic { enableMicrophone() }
                } catch {
                    status = boardString("无法恢复 HTTPS 音频。")
                }
            }
            if engine.isRunning { status = boardString("HTTPS 通话中") }
            if unavailable { return }
            if let payload = try? JSONEncoder().encode(NativeSignal(type: "fallback", attempt: sequence)) {
                _ = try? await request(room, "signal", id: id, body: payload)
            }
        }
    }

    // 信令交换成功不代表首帧已经到达，界面和回退逻辑还需跟踪实际媒体状态。
    private func connectRTC(_ room: Connection, id: String, video: Bool, sequence: Int, tracker: NativeVideoHealth?) async throws -> (RTCPeerConnection, RTCVideoTrack?) {
        let config = RTCConfiguration()
        config.sdpSemantics = .unifiedPlan
        config.bundlePolicy = .maxBundle
        config.rtcpMuxPolicy = .require
        if let raw = try? await request(room, "ice", id: id),
           let ice = try? JSONDecoder().decode(NativeICE.self, from: raw), !ice.iceServers.isEmpty {
            config.iceServers = ice.iceServers.map {
                RTCIceServer(urlStrings: $0.urls, username: $0.username, credential: $0.credential)
            }
        } else {
            config.iceServers = [RTCIceServer(urlStrings: ["stun:stun.miwifi.com:3478", "stun:stun.chat.bilibili.com:3478", "stun:stun.l.google.com:19302"])]
        }
        try Task.checkCancellation()
        let constraints = RTCMediaConstraints(mandatoryConstraints: nil, optionalConstraints: nil)
        guard let peer = rtcFactory.peerConnection(with: config, constraints: constraints, delegate: nil) else {
            throw BoardError(boardString("无法启动 WebRTC。"))
        }
        rtcConnection = peer
        if !video {
            let audio = rtcFactory.audioTrack(with: rtcFactory.audioSource(with: constraints), trackId: "iphone")
            audio.isEnabled = false
            rtcAudio = audio
            let audioInit = RTCRtpTransceiverInit()
            audioInit.direction = .sendRecv
            _ = peer.addTransceiver(with: audio, init: audioInit)
        }
        if video {
            let videoInit = RTCRtpTransceiverInit()
            videoInit.direction = .recvOnly
            _ = peer.addTransceiver(of: .video, init: videoInit)
        }
        let offer: RTCSessionDescription = try await withCheckedThrowingContinuation { continuation in
            peer.offer(for: constraints) { description, error in
                if let description { continuation.resume(returning: description) }
                else { continuation.resume(throwing: error ?? BoardError(boardString("无法生成 WebRTC 握手。"))) }
            }
        }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            peer.setLocalDescription(offer) { error in
                if let error { continuation.resume(throwing: error) } else { continuation.resume() }
            }
        }
        let gatherUntil = Date().addingTimeInterval(2.5)
        while peer.iceGatheringState != .complete && Date() < gatherUntil {
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        guard let local = peer.localDescription else { throw BoardError(boardString("WebRTC 握手未就绪。")) }
        let payload = try JSONEncoder().encode(NativeSignal(type: "offer", attempt: sequence, sdp: local.sdp))
        _ = try await request(room, "signal", id: id, body: payload)
        let answerUntil = Date().addingTimeInterval(10)
        var answer: RTCSessionDescription?
        while answer == nil && Date() < answerUntil {
            try Task.checkCancellation()
            if let data = try await request(room, "signal", id: id) {
                for line in String(decoding: data, as: UTF8.self).split(separator: "\n") {
                    guard let reply = try? JSONDecoder().decode(NativeSignal.self, from: Data(line.utf8)) else { continue }
                    guard reply.attempt == sequence else { continue }
                    if reply.type == "retry" { throw URLError(.cannotConnectToHost) }
                    if reply.type == "unavailable" { throw NegotiationError.unavailable }
                    if reply.type == "answer", let sdp = reply.sdp {
                        answer = RTCSessionDescription(type: .answer, sdp: sdp)
                        break
                    }
                }
            }
        }
        guard let answer else { throw BoardError(boardString("WebRTC 握手超时。")) }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            peer.setRemoteDescription(answer) { error in
                if let error { continuation.resume(throwing: error) } else { continuation.resume() }
            }
        }
        let videoTrack = peer.transceivers.compactMap { $0.receiver.track as? RTCVideoTrack }.first
        if let videoTrack, let tracker {
            tracker.resetStart()
            videoTrack.isEnabled = true
            videoTrack.add(tracker)
        }
        let connectUntil = Date().addingTimeInterval(8)
        do {
            while Date() < connectUntil {
                try Task.checkCancellation()
                if peer.connectionState == .connected || peer.iceConnectionState == .connected || peer.iceConnectionState == .completed {
                    return (peer, videoTrack)
                }
                if peer.connectionState == .failed || peer.connectionState == .closed || peer.iceConnectionState == .failed || peer.iceConnectionState == .closed {
                    throw BoardError(boardString("无法建立 WebRTC 通道。"))
                }
                try await Task.sleep(nanoseconds: 100_000_000)
            }
            throw BoardError(boardString("WebRTC 连接超时。"))
        } catch {
            if let videoTrack, let tracker { videoTrack.remove(tracker) }
            throw error
        }
    }

    private func closeRTC() {
        if let health { rtcVideo?.remove(health) }
        rtcVideo = nil
        health = nil
        rtcAudio = nil
        rtcConnected = false
        RTCAudioSession.sharedInstance().isAudioEnabled = false
        rtcConnection?.close()
        rtcConnection = nil
    }

    private func play(_ pcm: Data) {
        guard let buffer = makeVoicePCMBuffer(pcm, format: format) else { return }
        let count = Int(buffer.frameLength)
        if queuedSamples > 9600 {
            playbackGeneration += 1
            player.stop()
            player.play()
            queuedSamples = 0
        }
        let generation = playbackGeneration
        queuedSamples += count
        player.scheduleBuffer(buffer, completionCallbackType: .dataPlayedBack) { _ in
            Task { @MainActor [weak self] in
                guard let self, self.playbackGeneration == generation else { return }
                self.queuedSamples = max(0, self.queuedSamples - count)
            }
        }
    }

    func cameraMetrics(_ room: Connection, id: String) async -> String {
        guard let bytes = try? await request(room, "stats", id: id), videoSessionID == id else { return "" }
        let line = String(decoding: bytes, as: UTF8.self)
        return line.contains("JPEG") == (rtcVideo == nil) ? line : ""
    }

    private func request(_ room: Connection, _ action: String, id: String? = nil, body: Data = Data()) async throws -> Data? {
        let url = room.base.appendingPathComponent("call").appendingPathComponent(action)
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: action == "start" ? 10 : 5)
        req.httpMethod = "POST"
        req.httpBody = body
        req.setValue("1", forHTTPHeaderField: "X-Board-Client")
        req.setValue(room.token, forHTTPHeaderField: "X-Board-Key")
        req.setValue(id, forHTTPHeaderField: "X-Device-Session")
        // 仅在原通话内发送一次静音探测。权限拒绝、主动结束及取消不重试。
        func send() async throws -> (Data, URLResponse) {
            do {
                let result = try await network.data(for: req)
                if let code = (result.1 as? HTTPURLResponse)?.statusCode, [408,502,503,504].contains(code) {
                    throw URLError(.timedOut)
                }
                return result
            } catch let error as URLError {
                guard id != nil, action == "audio" || action == "media",
                      error.code == .timedOut || error.code == .networkConnectionLost || error.code == .notConnectedToInternet else { throw error }
                try await Task.sleep(nanoseconds: 300_000_000)
                var probe = req
                probe.httpBody = Data([0,0])
                return try await network.data(for: probe)
            }
        }
        let (data, response) = try await send()
        switch (response as? HTTPURLResponse)?.statusCode {
        case 200, 204: return data
        case 404 where action == "audio" || action == "video": return nil
        default:
            let error = String(decoding: data, as: UTF8.self)
            let errors = ["busy": boardString("教室正在通话。"), "not-ready": boardString("白板离线或通话组件尚未就绪。"),
                          "camera-off": boardString("白板摄像头未启用。"), "denied": boardString("请重新登录并检查教室权限。")]
            throw BoardError(errors[error] ?? boardString("无法连接教室通话。"))
        }
    }
}

@MainActor struct NativeCallSheet: View {
    @Environment(\.boardFamily) private var boardFamily
    let room: Connection
    @StateObject private var call = NativeCall()
    @AppStorage("teacher.call.video") private var video = true
    @State private var metrics = ""
    @State private var expandedVideo = false
    @State private var videoScale: CGFloat = 1
    @State private var videoOffset: CGSize = .zero
    @GestureState private var pinch: CGFloat = 1
    @GestureState private var drag: CGSize = .zero
    @State private var route: VideoRoute = .automatic
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase

    var body: some View {
        ZStack {
            if expandedVideo { fullScreenVideo }
            else { callControls }
        }
        .boardSwipeBack {
            guard !hasVideo || (videoScale == 1 && pinch == 1) else { return }
            if expandedVideo { expandedVideo = false }
            else { call.stop(); dismiss() }
        }
        .onChange(of: call.active) { if !$0 { expandedVideo = false; resetZoom() } }
        // 保持媒体收发与诊断隔离，切换教室或取消后不再写回。
        .task(id: call.videoSessionID) {
            metrics = ""
            guard let id = call.videoSessionID else { return }
            while !Task.isCancelled {
                do { try await Task.sleep(nanoseconds: 2_000_000_000) } catch { return }
                let line = await call.cameraMetrics(room, id: id)
                guard !Task.isCancelled, call.videoSessionID == id else { return }
                metrics = line
            }
        }
        .onChange(of: expandedVideo) { _ in videoOffset = .zero }
        .onChange(of: call.videoUnavailable) { if $0 { expandedVideo = false } }
        .onDisappear { call.stop() }
        .onChange(of: phase) { if $0 == .background { call.stop() } }
        .onReceive(NotificationCenter.default.publisher(for: AVAudioSession.interruptionNotification)) { _ in call.stop() }
    }

    private var outputMuteButton: some View {
        Button { call.toggleOutputMute() } label: {
            Image(systemName: call.outputMuted ? "speaker.slash.fill" : "speaker.wave.2.fill")
                .frame(minWidth: 32, minHeight: 32)
        }
        .accessibilityLabel(call.outputMuted ? boardString("恢复手机声音") : boardString("静音手机播放"))
    }

    private var hasVideo: Bool { call.rtcVideo != nil || call.frame != nil }

    private func resetZoom() {
        videoScale = 1
        videoOffset = .zero
    }

    // 手势只改变本机显示。先裁切再叠加按钮，旋转全屏时拖动坐标跟随画面。
    private func boundedOffset(_ delta: CGSize, scale: CGFloat, size: CGSize) -> CGSize {
        let source = call.videoSize ?? CGSize(width: 16, height: 9)
        let fit = min(size.width / max(1, source.width), size.height / max(1, source.height))
        let x = max(0, (source.width * fit * scale - size.width) / 2)
        let y = max(0, (source.height * fit * scale - size.height) / 2)
        return CGSize(width: min(x, max(-x, videoOffset.width + delta.width)),
                      height: min(y, max(-y, videoOffset.height + delta.height)))
    }

    private var videoPicture: some View {
        GeometryReader { area in
            let scale = min(4, max(1, videoScale * pinch))
            let pan = DragGesture().updating($drag) { value, state, _ in
                state = value.translation
            }.onEnded { value in
                videoOffset = boundedOffset(value.translation, scale: videoScale, size: area.size)
            }
            videoContent
                .frame(width: area.size.width, height: area.size.height)
                .scaleEffect(scale)
                .offset(boundedOffset(drag, scale: scale, size: area.size))
                .frame(width: area.size.width, height: area.size.height)
                .clipped()
                .contentShape(Rectangle())
                .gesture(MagnificationGesture().updating($pinch) { value, state, _ in
                    state = value
                }.onEnded { value in
                    videoScale = min(4, max(1, videoScale * value))
                    videoOffset = boundedOffset(.zero, scale: videoScale, size: area.size)
                })
                .simultaneousGesture(videoScale > 1 ? pan : nil)
                .onTapGesture(count: 2) {
                    if videoScale > 1 { resetZoom() } else { videoScale = 2 }
                }
        }
        .clipped()
    }

    @ViewBuilder private var videoContent: some View {
        if let track = call.rtcVideo {
            NativeRTCVideo(track: track)
        } else if let frame = call.frame {
            Image(uiImage: frame).resizable().scaledToFit()
        }
    }

    private var fullScreenVideo: some View {
        GeometryReader { geometry in
            let size = geometry.size
            let portrait = size.height > size.width
            ZStack {
                if hasVideo {
                    videoPicture.frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ProgressView(boardString("正在接收画面…")).tint(.white).foregroundStyle(.white)
                }
            }
            .frame(width: portrait ? size.height : size.width, height: portrait ? size.width : size.height)
            .overlay(alignment: .topLeading) {
                outputMuteButton
                    .frame(width: 44, height: 44)
                    .foregroundStyle(.white)
                    .background(BoardPalette.mediaBar.opacity(0.90), in: Circle())
                    .padding(12)
            }
            .overlay(alignment: .topTrailing) {
                Button { expandedVideo = false } label: {
                    Image(systemName: "arrow.down.right.and.arrow.up.left")
                        .font(.body.weight(.semibold))
                        .frame(width: 44, height: 44)
                        .foregroundStyle(.white)
                        .background(BoardPalette.mediaBar.opacity(0.90), in: Circle())
                }
                .accessibilityLabel(boardString("退出全屏"))
                .padding(12)
            }
            .rotationEffect(.degrees(portrait ? 90 : 0))
            .position(x: size.width / 2, y: size.height / 2)
        }
        .background(Color.black.ignoresSafeArea())
        .statusBarHidden(true)
        .persistentSystemOverlays(.hidden)
    }

    private var routePicker: some View {
        VStack(alignment: .leading, spacing: 6) {
            Label(boardString("画面通道"), systemImage: "network")
                .font(.subheadline.weight(.medium)).foregroundStyle(.secondary)
            Picker(boardString("画面通道"), selection: $route) {
                ForEach(VideoRoute.allCases, id: \.self) { option in
                    Text(option.title).tag(option)
                }
            }
            .pickerStyle(.segmented).labelsHidden()
            .disabled(call.active && (call.videoSessionID == nil || call.switchingRoute))
            .onChange(of: route) { value in
                if call.active { call.changeRoute(value, room: room) }
            }
        }
        .padding(10)
        .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 18, style: .continuous)
            .strokeBorder(Color.white.opacity(0.22)).allowsHitTesting(false))
    }

    private var callControls: some View {
        NavigationStack {
            // 视频上方只留白板端信息，通话模式与画面通道选项统一放在视频下方；
            // 顶部对齐让画面靠上展示，大字号或横屏时依然可以自然滚动。
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    Text(room.label)
                        .font(.title2.weight(.semibold))
                        .accessibilityAddTraits(.isHeader)
                    ZStack {
                        Color.black
                        if hasVideo {
                            videoPicture
                        } else {
                            VStack(spacing: 10) {
                                Image(systemName: call.videoUnavailable ? "video.slash" : video ? "video" : "waveform").font(.largeTitle)
                                Text(call.videoUnavailable ? "WebRTC" : call.active ? boardString("正在接通") : video ? boardString("等待视频") : boardString("语音通话"))
                                    .font(.subheadline)
                            }
                            .foregroundStyle(.white.opacity(0.8))
                            .padding(16)
                        }
                    }
                    .aspectRatio(16 / 9, contentMode: .fit)
                    .clipShape(RoundedRectangle(cornerRadius: 20))
                    .overlay(alignment: .bottomTrailing) {
                        if hasVideo {
                            Button { expandedVideo = true } label: {
                                Label(boardString("全屏"), systemImage: "arrow.up.left.and.arrow.down.right")
                                    .font(.subheadline.weight(.semibold))
                                    .padding(9)
                                    .foregroundStyle(.white)
                                    .background(.black.opacity(0.75), in: Capsule())
                            }
                            .padding(12)
                        }
                    }
                    if !call.status.isEmpty {
                        Label(call.status, systemImage: "waveform")
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                    if !metrics.isEmpty {
                        Text(boardString("采集 → 发送") + " · " + metrics)
                            .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if !call.active {
                        Picker(boardString("通话模式"), selection: $video) {
                            Text(boardString("视频通话")).tag(true)
                            Text(boardString("语音通话")).tag(false)
                        }.pickerStyle(.segmented)
                    }
                    if video { routePicker }
                }
                .frame(maxWidth: 680)
                .padding(.horizontal, 18).padding(.top, 12).padding(.bottom, 18)
                .frame(maxWidth: .infinity, alignment: .top)
            }
            .scrollDisabled(hasVideo && videoScale > 1)
            .background { BoardBackdrop() }
            .safeAreaInset(edge: .bottom, spacing: 0) {
                HStack(spacing: 10) {
                    if call.active {
                        outputMuteButton.buttonStyle(BoardPressStyle(.bordered))
                        Button { Task { await call.toggleMicrophone() } } label: {
                            Label(call.microphone ? boardString("关闭麦克风") : boardString("开启麦克风"),
                                  systemImage: call.microphone ? "mic.fill" : "mic.slash")
                                .labelStyle(.iconOnly).frame(minWidth: 32, minHeight: 32)
                        }
                        .buttonStyle(BoardPressStyle(.bordered))
                        .accessibilityValue(call.microphone ? boardString("开") : boardString("关"))
                    }
                    Button {
                        if call.active { call.stop() } else { call.start(room: room, video: video, selected: route) }
                    } label: {
                        Label(call.active ? boardString("结束通话") : boardString("开始通话"),
                              systemImage: call.active ? "phone.down.fill" : "phone.fill")
                            .frame(maxWidth: .infinity, minHeight: 32)
                    }
                    .buttonStyle(BoardPressStyle(.prominent))
                    .tint(call.active ? BoardPalette.recording : boardFamily.action)
                }
                .padding(.horizontal, 18).padding(.vertical, 10)
                .background { BoardActionBar() }
            }
            .boardBar()
            .navigationTitle(boardString("实时通话"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button(boardString("关闭")) { call.stop(); dismiss() } }
            }
        }
    }
}
