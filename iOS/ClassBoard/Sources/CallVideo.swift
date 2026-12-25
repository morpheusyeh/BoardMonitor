// 通话视频渲染与协商模型。视图替换或销毁时解除轨道绑定，避免后台持续送帧。
import SwiftUI
import UIKit
import WebRTC

final class NativeVideoHealth: NSObject, RTCVideoRenderer {
    private let lock = NSLock()
    private var lastFrame = ProcessInfo.processInfo.systemUptime

    private var received = false

    func resetStart() {
        lock.lock()
        if !received { lastFrame = ProcessInfo.processInfo.systemUptime }
        lock.unlock()
    }

    var hasFrame: Bool {
        lock.lock()
        defer { lock.unlock() }
        return received
    }

    var stalled: Bool {
        lock.lock()
        defer { lock.unlock() }
        // 首帧等待留足公网 TURN/DTLS 与首个关键帧到达时间，避免刚建连就误判黑屏回退。
        let limit: TimeInterval = received ? 7.5 : 8.0
        return ProcessInfo.processInfo.systemUptime - lastFrame > limit
    }

    // WebRTC 渲染回调与主线程读取手势边界并发，沿用首帧监测锁。
    private var dimensions: CGSize?
    var videoSize: CGSize? {
        lock.lock()
        defer { lock.unlock() }
        return dimensions
    }

    func setSize(_ size: CGSize) {
        guard size.width > 0, size.height > 0 else { return }
        lock.lock()
        dimensions = size
        lock.unlock()
    }

    func renderFrame(_ frame: RTCVideoFrame?) {
        guard let frame else { return }
        lock.lock()
        received = true
        lastFrame = ProcessInfo.processInfo.systemUptime
        if frame.width > 0 && frame.height > 0 {
            dimensions = CGSize(width: Int(frame.width), height: Int(frame.height))
        }
        lock.unlock()
    }
}

// 显式托管 RTCMTLVideoView 布局，避免 SwiftUI GeometryReader/ScrollView 初始 0x0 尺寸导致 Metal 画布黑屏不刷新。
final class NativeRTCVideoContainer: UIView {
    let videoView: RTCMTLVideoView = {
        let view = RTCMTLVideoView(frame: .zero)
        view.videoContentMode = .scaleAspectFit
        view.backgroundColor = .black
        view.clipsToBounds = true
        return view
    }()

    override init(frame: CGRect) {
        super.init(frame: frame)
        backgroundColor = .black
        clipsToBounds = true
        addSubview(videoView)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError() }

    override func layoutSubviews() {
        super.layoutSubviews()
        if videoView.frame != bounds {
            videoView.frame = bounds
            videoView.setNeedsLayout()
        }
    }
}

struct NativeRTCVideo: UIViewRepresentable {
    let track: RTCVideoTrack

    final class Coordinator {
        var track: RTCVideoTrack?
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeUIView(context: Context) -> NativeRTCVideoContainer {
        NativeRTCVideoContainer(frame: .zero)
    }

    func updateUIView(_ container: NativeRTCVideoContainer, context: Context) {
        container.setNeedsLayout()
        let current = context.coordinator.track
        guard current !== track else { return }
        current?.remove(container.videoView)
        track.isEnabled = true
        track.add(container.videoView)
        context.coordinator.track = track
    }

    static func dismantleUIView(_ container: NativeRTCVideoContainer, coordinator: Coordinator) {
        coordinator.track?.remove(container.videoView)
        coordinator.track = nil
    }
}

struct NativeICE: Decodable {
    struct Server: Decodable {
        let urls: [String]
        let username: String?
        let credential: String?

        init(from decoder: Decoder) throws {
            let fields = try decoder.container(keyedBy: CodingKeys.self)
            if let list = try? fields.decode([String].self, forKey: .urls) { urls = list }
            else { urls = [try fields.decode(String.self, forKey: .urls)] }
            username = try fields.decodeIfPresent(String.self, forKey: .username)
            credential = try fields.decodeIfPresent(String.self, forKey: .credential)
        }

        enum CodingKeys: String, CodingKey { case urls, username, credential }
    }
    let iceServers: [Server]
}

struct NativeSignal: Codable {
    let type: String
    let attempt: Int
    var sdp: String? = nil
}
