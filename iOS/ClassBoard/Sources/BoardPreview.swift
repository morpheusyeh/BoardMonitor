// 预览与图片控制共用缩放坐标。解码基准图属于当前画布，换班、断线时不能沿用旧标识。
import SwiftUI
import Combine
import UIKit
import AVFoundation
import CryptoKit

// 每间教室拥有独立的串行输入通道。状态不依赖 SwiftUI 每次刷新时创建的视图副本。
@MainActor final class BoardInputChannel: ObservableObject {
    @Published var status = ""
    private var pending: [(Data, TimeInterval)] = []
    private var worker: Task<Void, Never>?
    private var watchdog: Task<Void, Never>?
    private var clearNotice: Task<Void, Never>?
    private var generation = 0
    // 记录最近一次控屏点击/拖拽的归一化落点与当前可见视口区域，供滚轮按钮定位目标窗口。
    private var lastPointer: (UInt16, UInt16)?
    private var visibleViewport = CGRect(x: 0, y: 0, width: 1, height: 1)

    func stop() {
        generation += 1
        worker?.cancel()
        worker = nil
        watchdog?.cancel()
        watchdog = nil
        pending.removeAll()
    }

    func updateViewport(_ normalizedRect: CGRect) {
        let clamped = normalizedRect.intersection(CGRect(x: 0, y: 0, width: 1, height: 1))
        visibleViewport = clamped.isNull || clamped.isEmpty ? CGRect(x: 0, y: 0, width: 1, height: 1) : clamped
    }

    func resetPointer() {
        lastPointer = nil
        visibleViewport = CGRect(x: 0, y: 0, width: 1, height: 1)
    }

    // 优先在最近一次点击/拖拽落点滚动；若尚未点击或已缩放平移离开旧落点，则回退到当前可见画面中心。
    func scrollTarget() -> (UInt16, UInt16) {
        if let pt = lastPointer {
            let nx = CGFloat(pt.0) / 65535
            let ny = CGFloat(pt.1) / 65535
            if nx >= visibleViewport.minX && nx <= visibleViewport.maxX &&
                ny >= visibleViewport.minY && ny <= visibleViewport.maxY {
                return pt
            }
        }
        let cx = min(1, max(0, visibleViewport.midX))
        let cy = min(1, max(0, visibleViewport.midY))
        return (UInt16((cx * 65535).rounded()), UInt16((cy * 65535).rounded()))
    }

    private func recordPointer(from packet: Data) {
        let base = packet.startIndex
        guard packet.count >= 2, packet[base] == 77 else { return }
        switch packet[base + 1] {
        case 76, 68, 82:
            // 多个模式末尾的 where 只约束最后一项，三种点击都必须先检查完整坐标。
            guard packet.count == 6 else { return }
            let x = UInt16(packet[base + 2]) | (UInt16(packet[base + 3]) << 8)
            let y = UInt16(packet[base + 4]) | (UInt16(packet[base + 5]) << 8)
            lastPointer = (x, y)
        case 71 where packet.count == 10:
            let x = UInt16(packet[base + 6]) | (UInt16(packet[base + 7]) << 8)
            let y = UInt16(packet[base + 8]) | (UInt16(packet[base + 9]) << 8)
            lastPointer = (x, y)
        default:
            break
        }
    }

    private func notice(_ message: String, duration: UInt64) {
        clearNotice?.cancel()
        status = message
        clearNotice = Task { [weak self] in
            do { try await Task.sleep(nanoseconds: duration) } catch { return }
            self?.status = ""
        }
    }

    func send(_ packet: Data, board: BoardControl, room: Connection, disable: @escaping () -> Void) {
        recordPointer(from: packet)
        let isPen = packet.count >= 2 && packet[packet.startIndex] == 77 &&
            (packet[packet.startIndex + 1] == 65 || packet[packet.startIndex + 1] == 85 || packet[packet.startIndex + 1] == 67)
        // 只合并尚未出队且同笔连续的分段。跨过撤销或清空合并会改变操作顺序。
        let stroke = isPen && packet[packet.startIndex + 1] == 65
        if isPen && packet[packet.startIndex + 1] == 67 { pending.removeAll() }
        if stroke, packet.count >= 14, let (last, queued) = pending.last,
           last.count >= 14, last.prefix(8) == packet.prefix(8),
           last.suffix(4) == packet.dropFirst(10).prefix(4),
           last.count + packet.count - 14 <= 1010 {
            var joined = last
            joined.append(contentsOf: packet.dropFirst(14))
            let count = (joined.count - 10) / 4
            joined[joined.startIndex + 8] = UInt8(count)
            pending[pending.count - 1] = (joined, queued)
            return
        }
        guard pending.count < (isPen ? (stroke ? 22 : 24) : 4) else {
            notice(boardString(isPen ? "批注队列已满，请核对画面。" : "操作较多，请稍候。"), duration: 2_500_000_000)
            return
        }
        pending.append((packet, ProcessInfo.processInfo.systemUptime))
        guard worker == nil else { return }
        let owner = generation
        worker = Task { @MainActor in
            defer {
                if generation == owner {
                    worker = nil
                    watchdog?.cancel()
                    watchdog = nil
                }
            }
            while owner == generation && !pending.isEmpty {
                let (data, time) = pending.removeFirst()
                guard ProcessInfo.processInfo.systemUptime - time < 2 else {
                    notice(boardString("操作已过期，请核对画面后重试。"), duration: 3_000_000_000)
                    continue
                }
                // 连续书写不能立即盖掉队列溢出或过期提示。
                if data.prefix(2) != Data([77, 65]) {
                    clearNotice?.cancel()
                    status = ""
                }
                // 即使网络栈未完成回调也释放队列。旧请求的结果不能覆盖重连后新操作的提示。
                watchdog = Task { [weak self] in
                    do { try await Task.sleep(nanoseconds: 4_500_000_000) } catch { return }
                    guard let self, self.generation == owner, !Task.isCancelled else { return }
                    self.stop()
                    self.notice(boardString("未收到白板确认，请先查看状态。"), duration: 4_000_000_000)
                }
                do {
                    let reply = try await board.call(room, "scene", payload: data, observing: true)
                    guard owner == generation else { return }
                    watchdog?.cancel()
                    // 只有有效的白板状态回执才能标记成功，HTTP 200 或本地触点圆圈都不足以证明执行。
                    let parts = reply.split(separator: "|", omittingEmptySubsequences: false)
                    guard parts.count == 2, ["idle","text","read","photo","audio"].contains(String(parts[0])),
                          let revision = Int(parts[1]), revision > 0 else {
                        throw BoardError(boardString("未收到白板确认，请先查看状态。"))
                    }
                    // 连续画笔分段不刷屏提示“白板已确认”，避免遮挡书写视野。
                    let isPenStroke = data.count >= 2 && data[data.startIndex] == 77 && data[data.startIndex + 1] == 65
                    if !isPenStroke { notice(boardString("白板已确认"), duration: 800_000_000) }
                } catch {
                    guard owner == generation, !(error is CancellationError), !Task.isCancelled else { return }
                    pending.removeAll()
                    let message = error.localizedDescription
                    notice(message, duration: 5_000_000_000)
                    if message == boardString("白板端已停止远程桌面操控。") ||
                        message == boardString("登录失效或教室授权已撤销，请重新登录。") { disable() }
                    return
                }
            }
        }
    }
}

enum RemotePacket {
    static func mouse(_ op: UInt8, _ x: UInt16, _ y: UInt16) -> Data {
        Data([77, op, UInt8(x & 255), UInt8(x >> 8), UInt8(y & 255), UInt8(y >> 8)])
    }
    static func drag(_ x1: UInt16, _ y1: UInt16, _ x2: UInt16, _ y2: UInt16) -> Data {
        Data([77, 71, UInt8(x1 & 255), UInt8(x1 >> 8), UInt8(y1 & 255), UInt8(y1 >> 8),
              UInt8(x2 & 255), UInt8(x2 >> 8), UInt8(y2 & 255), UInt8(y2 >> 8)])
    }
    static func wheel(_ x: UInt16, _ y: UInt16, _ delta: Int16) -> Data {
        let d = Int16(max(-1200, min(1200, Int(delta))))
        return Data([77, 87, UInt8(x & 255), UInt8(x >> 8), UInt8(y & 255), UInt8(y >> 8),
                     UInt8(truncatingIfNeeded: d), UInt8(truncatingIfNeeded: d >> 8)])
    }
    static func key(_ vk: UInt8, _ mods: UInt8 = 0) -> Data {
        Data([77, 75, vk, mods & 7])
    }
    static func text(_ raw: String) -> Data? {
        let clean = raw.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
        var utf = Data()
        for ch in clean {
            let scalars = ch.unicodeScalars
            if scalars.contains(where: { $0.value < 32 && $0.value != 10 }) { continue }
            let piece = Data(String(ch).utf8)
            if utf.count + piece.count > 400 { break }
            utf.append(piece)
        }
        guard !utf.isEmpty else { return nil }
        return Data([77, 84]) + utf
    }
    static let penRGB: [(UInt8, UInt8, UInt8)] = [
        (255, 59, 48), (255, 204, 0), (10, 132, 255), (52, 199, 89), (255, 255, 255), (28, 28, 30)
    ]
    static let penColorNames = ["红", "黄", "蓝", "绿", "白", "黑"]
    static let penWidths: [UInt8] = [4, 8, 15]
    static let penWidthNames = ["细", "中", "粗"]
    static func penColor(_ index: Int) -> Color {
        let c = penRGB[max(0, min(penRGB.count - 1, index))]
        return Color(red: Double(c.0) / 255, green: Double(c.1) / 255, blue: Double(c.2) / 255)
    }
    static func penStroke(id: UInt16, colorIdx: Int, widthIdx: Int, points: [(UInt16, UInt16)]) -> Data? {
        guard !points.isEmpty else { return nil }
        let n = min(points.count, 250)
        let c = penRGB[max(0, min(penRGB.count - 1, colorIdx))]
        let w = penWidths[max(0, min(penWidths.count - 1, widthIdx))]
        var out = Data(capacity: 10 + n * 4)
        out.append(contentsOf: [77, 65, UInt8(id & 255), UInt8(id >> 8), c.0, c.1, c.2, w, UInt8(n & 255), UInt8(n >> 8)])
        for i in 0..<n {
            let pt = points[i]
            out.append(contentsOf: [UInt8(pt.0 & 255), UInt8(pt.0 >> 8), UInt8(pt.1 & 255), UInt8(pt.1 >> 8)])
        }
        return out
    }
    static func penUndo() -> Data { Data([77, 85]) }
    static func penClear() -> Data { Data([77, 67]) }
}

enum RemoteDeckKey: String, CaseIterable, Identifiable {
    case previous = "上一页"
    case next = "下一页"
    case scrollUp = "向上滚动"
    case scrollDown = "向下滚动"
    case text = "输入文字"
    case space = "空格"
    case enter = "回车"
    case escape = "Esc"
    case backspace = "退格"
    case deleteForward = "向后删除"
    case refresh = "F5"

    var id: String { rawValue }

    func perform(send: (Data) -> Void, scrollTarget: () -> (UInt16, UInt16) = { (32768, 32768) }, onText: () -> Void) {
        switch self {
        case .previous: send(RemotePacket.key(37))
        case .next: send(RemotePacket.key(39))
        case .scrollUp:
            let pt = scrollTarget()
            send(RemotePacket.wheel(pt.0, pt.1, 240))
        case .scrollDown:
            let pt = scrollTarget()
            send(RemotePacket.wheel(pt.0, pt.1, -240))
        case .text: onText()
        case .space: send(RemotePacket.key(32))
        case .enter: send(RemotePacket.key(13))
        case .escape: send(RemotePacket.key(27))
        case .backspace: send(RemotePacket.key(8))
        case .deleteForward: send(RemotePacket.key(46))
        case .refresh: send(RemotePacket.key(116))
        }
    }
}

// 发送后立即收起焦点并关闭编辑框，返回白板操控画面。
@MainActor struct BoardRemoteEditor: View {
    let send: (Data) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var draft = ""
    @FocusState private var focused: Bool

    var body: some View {
        NavigationStack {
            TextEditor(text: $draft)
                .focused($focused)
                .padding()
                .accessibilityLabel(boardString("输入文字"))
                .navigationTitle(boardString("发送到白板输入框"))
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button(boardString("关闭")) { dismiss() }
                    }
                    ToolbarItem(placement: .confirmationAction) {
                        Button(boardString("发送")) {
                            guard let packet = RemotePacket.text(draft) else { return }
                            send(packet)
                            draft = ""
                            focused = false
                            dismiss()
                        }.disabled(draft.utf8.count > 400 || RemotePacket.text(draft) == nil)
                    }
                }
                .safeAreaInset(edge: .bottom) {
                    Text("\(draft.utf8.count) / 400 B").font(.caption).monospacedDigit()
                }
                .onAppear { focused = true }
        }
    }
}

@MainActor struct RemoteDeckBar: View {
    @Binding var clickMode: UInt8
    let send: (Data) -> Void
    var scrollTarget: () -> (UInt16, UInt16) = { (32768, 32768) }
    let onText: () -> Void
    @State private var keyboardExpanded = false
    /// 横屏全屏操控直接平铺全部常用与辅助按键（含空格、F5），不再显示重复的折叠键盘入口。
    var landscape = false

    var body: some View {
        if landscape {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 6) {
                    mousePicker.frame(minWidth: 150, maxWidth: 196)
                    quickButton(boardString("向下滚动"), icon: "arrow.down") {
                        let pt = scrollTarget()
                        send(RemotePacket.wheel(pt.0, pt.1, -240))
                    }
                    quickButton(boardString("向上滚动"), icon: "arrow.up") {
                        let pt = scrollTarget()
                        send(RemotePacket.wheel(pt.0, pt.1, 240))
                    }
                    quickButton(boardString("上一页"), icon: "chevron.left") {
                        send(RemotePacket.key(37))
                    }
                    quickButton(boardString("下一页"), icon: "chevron.right") {
                        send(RemotePacket.key(39))
                    }
                    quickButton(boardString("回车"), icon: "return") {
                        send(RemotePacket.key(13))
                    }
                    quickButton("Esc", icon: "escape") {
                        send(RemotePacket.key(27))
                    }
                    quickButton(boardString("输入文字"), icon: "character.cursor.ibeam") {
                        onText()
                    }
                    quickButton(boardString("空格"), icon: "space") {
                        send(RemotePacket.key(32))
                    }
                    quickButton(boardString("退格"), icon: "delete.left") { send(RemotePacket.key(8)) }
                    quickButton(boardString("向后删除"), icon: "delete.right") { send(RemotePacket.key(46)) }
                    quickButton("F5", icon: "arrow.clockwise") {
                        send(RemotePacket.key(116))
                    }
                }
                .padding(.horizontal, 10).padding(.vertical, 6)
            }
            .background(Color(white: 0.14), in: RoundedRectangle(cornerRadius: 12))
        } else {
            // 辅助键可连续点按，只有再次点键盘或退出操控才收起。
            HStack(spacing: 6) {
                if keyboardExpanded {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 6) {
                            ForEach(RemoteDeckKey.allCases) { key in
                                Button(boardString(key.rawValue)) {
                                    key.perform(send: send, scrollTarget: scrollTarget, onText: onText)
                                }
                                .buttonStyle(BoardPressStyle(.bordered)).tint(.white)
                                .frame(minHeight: 44)
                            }
                        }
                    }
                } else {
                    mousePicker
                    Button {
                        let pt = scrollTarget()
                        send(RemotePacket.wheel(pt.0, pt.1, -240))
                    } label: {
                        Text(boardString("向下滚动")).font(.subheadline).fixedSize()
                            .frame(minHeight: 36)
                    }
                    .buttonStyle(BoardPressStyle(.bordered)).tint(.white)
                }
                keyboardControl
            }
            .padding(.horizontal, 10).padding(.vertical, 6)
            .background(Color(white: 0.14), in: RoundedRectangle(cornerRadius: 12))
        }
    }

    // 左键模式下单指拖动超过阈值本身就会发送拖拽包，因此分段栏去掉「拖拽」改放「向下滚动」动作按钮。
    private var mousePicker: some View {
        Picker(boardString("鼠标模式"), selection: $clickMode) {
            Text(boardString("左键")).tag(UInt8(76))
            Text(boardString("双击")).tag(UInt8(68))
            Text(boardString("右键")).tag(UInt8(82))
        }
        .pickerStyle(.segmented)
        .colorScheme(.dark)
    }

    private func quickButton(_ title: String, icon: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Label(title, systemImage: icon)
                .font(.subheadline).fixedSize()
                .frame(minHeight: 36)
        }
        .buttonStyle(BoardPressStyle(.bordered)).tint(.white)
    }

    private var keyboardControl: some View {
        Button { keyboardExpanded.toggle() } label: { keyboardLabel }
            .buttonStyle(BoardPressStyle(.bordered)).tint(.white)
            .accessibilityValue(keyboardExpanded ? boardString("开") : boardString("关"))
    }

    private var keyboardLabel: some View {
        Label(boardString("键盘和滚动"), systemImage: keyboardExpanded ? "keyboard.chevron.compact.down" : "keyboard")
            .labelStyle(.iconOnly).frame(minWidth: 40, minHeight: 36)
    }
}

@MainActor struct PenDeckBar: View {
    @Binding var colorIdx: Int
    @Binding var widthIdx: Int
    let send: (Data) -> Void
    var onClearLocal: () -> Void = {}

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                ForEach(0..<RemotePacket.penRGB.count, id: \.self) { i in
                    Button {
                        colorIdx = i
                    } label: {
                        Circle()
                            .fill(RemotePacket.penColor(i))
                            .frame(width: 24, height: 24)
                            .overlay {
                                Circle().stroke(i == colorIdx ? Color.white : Color.white.opacity(0.35), lineWidth: i == colorIdx ? 2.5 : 1)
                            }
                    }
                    .buttonStyle(BoardPressStyle(.plain))
                    .accessibilityLabel(boardString(RemotePacket.penColorNames[i]))
                }
                ForEach(0..<RemotePacket.penWidthNames.count, id: \.self) { i in
                    Button {
                        widthIdx = i
                    } label: {
                        Text(boardString(RemotePacket.penWidthNames[i]))
                            .font(.subheadline).fixedSize()
                            .frame(minHeight: 34)
                    }
                    .buttonStyle(BoardPressStyle(i == widthIdx ? .prominent : .bordered))
                    .tint(i == widthIdx ? Color.orange : Color.white)
                }
                Button {
                    send(RemotePacket.penUndo())
                } label: {
                    Label(boardString("撤销"), systemImage: "arrow.uturn.backward")
                        .font(.subheadline).fixedSize()
                        .frame(minHeight: 34)
                }
                .buttonStyle(BoardPressStyle(.bordered)).tint(.white)
                Button {
                    onClearLocal()
                    send(RemotePacket.penClear())
                } label: {
                    Label(boardString("清空"), systemImage: "trash")
                        .font(.subheadline).fixedSize()
                        .frame(minHeight: 34)
                }
                .buttonStyle(BoardPressStyle(.bordered)).tint(.red)
            }
            .padding(.horizontal, 10).padding(.vertical, 6)
        }
        .background(Color(white: 0.14), in: RoundedRectangle(cornerRadius: 12))
    }
}

// 画笔批注触摸层：单指书写平滑轨迹，双指缩放/平移本机视口。
@MainActor private struct PenSurface: UIViewRepresentable {
    let ready: Bool
    let onBegin: (CGPoint) -> Void
    let onMove: (CGPoint) -> Void
    let onEnd: () -> Void
    let transform: (CGPoint, CGPoint, CGFloat) -> Void

    func makeUIView(context: Context) -> PenTouchView {
        let view = PenTouchView()
        view.isMultipleTouchEnabled = true
        view.backgroundColor = .clear
        return view
    }

    func updateUIView(_ view: PenTouchView, context: Context) {
        view.onBegin = onBegin
        view.onMove = onMove
        view.onEnd = onEnd
        view.transformView = transform
        view.ready = ready
        if !ready { view.cancelStroke() }
    }

    final class PenTouchView: UIView {
        var onBegin: ((CGPoint) -> Void)?
        var onMove: ((CGPoint) -> Void)?
        var onEnd: (() -> Void)?
        var transformView: ((CGPoint, CGPoint, CGFloat) -> Void)?
        var ready = false
        private var points: [ObjectIdentifier: CGPoint] = [:]
        private var drawing = false
        private var initialSize = CGSize.zero

        func cancelStroke() {
            if drawing { drawing = false; onEnd?() }
            points.removeAll()
        }

        override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent?) {
            guard ready else { return }
            if points.isEmpty { initialSize = bounds.size }
            for touch in touches { points[ObjectIdentifier(touch)] = touch.location(in: self) }
            if points.count == 1, let p = points.values.first {
                drawing = true
                onBegin?(p)
            } else if drawing {
                drawing = false
                onEnd?()
            }
        }

        override func touchesMoved(_ touches: Set<UITouch>, with event: UIEvent?) {
            guard ready, bounds.size == initialSize else { cancelStroke(); return }
            let before = Array(points.values)
            for touch in touches where points[ObjectIdentifier(touch)] != nil {
                points[ObjectIdentifier(touch)] = touch.location(in: self)
            }
            if drawing, points.count == 1, let p = points.values.first {
                onMove?(p)
                return
            }
            guard before.count == 2 else { return }
            let after = Array(points.values)
            func center(_ p: [CGPoint]) -> CGPoint {
                CGPoint(x: (p[0].x + p[1].x) / 2, y: (p[0].y + p[1].y) / 2)
            }
            func span(_ p: [CGPoint]) -> CGFloat {
                max(1, hypot(p[1].x - p[0].x, p[1].y - p[0].y))
            }
            transformView?(center(before), center(after), span(after) / span(before))
        }

        override func touchesEnded(_ touches: Set<UITouch>, with event: UIEvent?) {
            for touch in touches { points.removeValue(forKey: ObjectIdentifier(touch)) }
            if drawing && points.isEmpty {
                drawing = false
                onEnd?()
            }
        }

        override func touchesCancelled(_ touches: Set<UITouch>, with event: UIEvent?) {
            cancelStroke()
        }
    }
}

// 控屏只使用这一层收集触点。第二指加入后整轮触摸只改变本机视口，
// 包括双指先后抬起时剩下的一指。画面换帧不重建触摸状态。
@MainActor private struct ControlSurface: UIViewRepresentable {
    let ready: Bool
    let single: (CGPoint, CGPoint) -> Void
    let transform: (CGPoint, CGPoint, CGFloat) -> Void

    func makeUIView(context: Context) -> TouchView {
        let view = TouchView()
        view.isMultipleTouchEnabled = true
        view.backgroundColor = .clear
        return view
    }

    func updateUIView(_ view: TouchView, context: Context) {
        view.single = single
        view.transformView = transform
        view.ready = ready
        if !ready { view.cancelStroke() }
    }

    final class TouchView: UIView {
        var single: ((CGPoint, CGPoint) -> Void)?
        var transformView: ((CGPoint, CGPoint, CGFloat) -> Void)?
        var ready = false
        private var points: [ObjectIdentifier: CGPoint] = [:]
        private var start: CGPoint?
        private var initialSize = CGSize.zero

        func cancelStroke() {
            start = nil
            points.removeAll()
        }

        override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent?) {
            guard ready else { return }
            if points.isEmpty { initialSize = bounds.size }
            for touch in touches { points[ObjectIdentifier(touch)] = touch.location(in: self) }
            start = points.count == 1 ? points.values.first : nil
        }

        override func touchesMoved(_ touches: Set<UITouch>, with event: UIEvent?) {
            guard ready, bounds.size == initialSize else { cancelStroke(); return }
            let before = Array(points.values)
            for touch in touches where points[ObjectIdentifier(touch)] != nil {
                points[ObjectIdentifier(touch)] = touch.location(in: self)
            }
            guard before.count == 2 else { return }
            let after = Array(points.values)
            func center(_ p: [CGPoint]) -> CGPoint {
                CGPoint(x: (p[0].x + p[1].x) / 2, y: (p[0].y + p[1].y) / 2)
            }
            func span(_ p: [CGPoint]) -> CGFloat {
                max(1, hypot(p[1].x - p[0].x, p[1].y - p[0].y))
            }
            transformView?(center(before), center(after), span(after) / span(before))
        }

        override func touchesEnded(_ touches: Set<UITouch>, with event: UIEvent?) {
            let origin = start
            start = nil
            for touch in touches {
                let tracked = points.removeValue(forKey: ObjectIdentifier(touch)) != nil
                if tracked, ready, bounds.size == initialSize, let origin, points.isEmpty {
                    single?(origin, touch.location(in: self))
                }
            }
        }

        override func touchesCancelled(_ touches: Set<UITouch>, with event: UIEvent?) {
            cancelStroke()
        }
    }
}

@MainActor struct HDCanvas: View {
    @ObservedObject var board: BoardControl
    let room: Connection
    var onPhotoDrag: ((CGSize) -> Void)? = nil
    var rotated = false
    var localViewport = false
    var showZoomControls = true
    var remoteControl = false
    var penMode = false
    var penColorIdx = 0
    var penWidthIdx = 1
    var clickMode: UInt8 = 76
    var onRemoteSend: ((Data) -> Void)? = nil
    var onViewportChange: ((CGRect) -> Void)? = nil
    var inputStatus = ""
    var toolDeck: AnyView? = nil
    @ScaledMetric(relativeTo: .subheadline) private var deckHeight: CGFloat = 56
    @State private var image: UIImage?
    private struct Tile: Identifiable {
        let id = UUID()
        let picture: UIImage
        let origin: CGPoint
    }
    @State private var tiles: [Tile] = []

    // 独立的小图层由系统合成，缩放和触摸仍共用同一画布。达到上限才按白板原像素合并。
    private func appendTile(_ picture: UIImage, at origin: CGPoint) {
        guard let base = image else { return }
        tiles.append(Tile(picture: picture, origin: origin))
        let area = tiles.reduce(CGFloat.zero) { $0 + $1.picture.size.width * $1.picture.size.height }
        guard tiles.count > 12 || area * 3 > base.size.width * base.size.height else { return }
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        format.opaque = true
        image = UIGraphicsImageRenderer(size: base.size, format: format).image { _ in
            base.draw(at: .zero)
            for tile in tiles { tile.picture.draw(at: tile.origin) }
        }
        tiles.removeAll()
    }

    private func previewLayers(_ picture: UIImage, frame: CGRect) -> some View {
        let scale = frame.width / picture.size.width
        return Image(uiImage: picture).resizable()
            .frame(width: frame.width, height: frame.height)
            .overlay(alignment: .topLeading) {
                ZStack(alignment: .topLeading) {
                    ForEach(tiles) { tile in
                        Image(uiImage: tile.picture).resizable()
                            .frame(width: tile.picture.size.width * scale, height: tile.picture.size.height * scale)
                            .offset(x: tile.origin.x * scale, y: tile.origin.y * scale)
                    }
                }.allowsHitTesting(false).accessibilityHidden(true)
            }
            .transaction { $0.animation = nil }
            .position(x: frame.midX, y: frame.midY)
    }
    @State private var note = boardString("正在连接教室…")
    // 仅在生命周期或教室变化时重建预览任务；切换操控/画笔只更新实时取帧参数，不中断已建立的视频流。
    private struct PreviewMode: Equatable {
        let phase: ScenePhase
        let room: URL
    }
    @MainActor private final class PreviewPacing: ObservableObject {
        var interactive = false
    }
    @StateObject private var pacing = PreviewPacing()
    @State private var recovering = false
    @State private var frameMillis = 0
    @State private var receivedFPS: Int?
    @State private var streamMetric = ""
    @State private var meanMillis = 0
    @Environment(\.scenePhase) private var phase
    @State private var lastPhotoTranslation = CGSize.zero
    @State private var zoom = CGFloat(1)
    @GestureState private var pinch = CGFloat(1)
    @State private var pan = CGSize.zero
    @GestureState private var translation = CGSize.zero
    @State private var zoomMenuOffset = CGSize.zero
    @GestureState private var zoomMenuDrag = CGSize.zero
    @State private var ripplePos: CGPoint? = nil
    @State private var penStrokeId: UInt16 = UInt16.random(in: 1...65535)
    @State private var penBuf: [(UInt16, UInt16)] = []
    @State private var penLiveNorm: [CGPoint] = []
    @State private var penLastFlush: UInt64 = 0
    @State private var penClearTask: Task<Void, Never>? = nil

    @ViewBuilder private func zoomButtons(in size: CGSize) -> some View {
        Button { changeZoom(zoom / 1.25, size: size) } label: {
            Label(boardString("缩小画面"), systemImage: "minus").labelStyle(.iconOnly).frame(width: 44, height: 44)
        }
        Button { changeZoom(1, size: size) } label: {
            Text(boardString("适应")).font(.footnote).frame(minWidth: 44, minHeight: 44)
        }.accessibilityLabel(boardString("适应屏幕"))
        Button { changeZoom(zoom * 1.25, size: size) } label: {
            Label(boardString("放大画面"), systemImage: "plus").labelStyle(.iconOnly).frame(width: 44, height: 44)
        }
    }

    var body: some View {
        // 工具栏与画布纵向分栏，避免放大或平移白板画面时被底部操控/画笔按钮遮挡。
        VStack(spacing: 0) {
            canvas
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            if localViewport && showZoomControls, let toolDeck {
                toolDeck
                    .frame(maxWidth: .infinity)
                    .frame(height: max(56, deckHeight))
                    .background(Color(white: 0.14))
                    .clipped()
            }
        }
        .background(Color.black)
        .onAppear {
            pacing.interactive = remoteControl || penMode || onPhotoDrag != nil
        }
        .onChange(of: remoteControl || penMode) { next in
            pacing.interactive = next || onPhotoDrag != nil
        }
        .task(id: PreviewMode(phase: phase, room: room.base)) {
            guard phase == .active else { image = nil; tiles.removeAll(); recovering = false; return }
            pacing.interactive = remoteControl || penMode || onPhotoDrag != nil
            let stream = LanPreview()
            defer { stream.close() }
            var hash: String? = room.base.scheme == "https" ? "00000000" : nil
            // 调图复用连续取帧与增量画布，但手势只移动照片，不接管桌面输入。
            let continuous = localViewport || onPhotoDrag != nil
            var original = false
            if localViewport && hash != nil {
                original = (try? await board.call(room, "previewquality", observing: true)) == "original1"
            }
            var failures = 0
            var unchangedFrames = 0
            var sampledAt = DispatchTime.now().uptimeNanoseconds
            var newImages = 0
            receivedFPS = nil
            streamMetric = ""
            // 每次预览独立计算指数平滑值，后台恢复后从首个有效样本重新开始。
            var average: Double?
            @MainActor func sleepPaced(_ duration: UInt64, wasInteractive: Bool) async throws {
                if wasInteractive || duration <= 100_000_000 {
                    try await Task.sleep(nanoseconds: duration)
                    return
                }
                var remaining = duration
                while remaining > 0 && !Task.isCancelled && !pacing.interactive {
                    let step = min(remaining, 100_000_000)
                    try await Task.sleep(nanoseconds: step)
                    remaining -= step
                }
            }
            while !Task.isCancelled {
                do {
                    let started = DispatchTime.now().uptimeNanoseconds
                    let frame = try await board.previewFrame(for: room, hash: hash, original: original, previous: image, stream: continuous ? stream : nil, control: pacing.interactive)
                    try Task.checkCancellation()
                    failures = 0
                    recovering = false
                    switch frame {
                    case let .patch(patch, point, nextHash):
                        appendTile(patch, at: point)
                        hash = nextHash
                        newImages += 1
                        unchangedFrames = 0
                    case let .image(next, nextHash):
                        tiles.removeAll()
                        newImages += 1
                        image = next
                        hash = nextHash
                        unchangedFrames = 0
                    case .unchanged:
                        unchangedFrames = min(unchangedFrames + 1, 6)
                    case .idle:
                        tiles.removeAll()
                        image = nil
                        note = boardString("白板当前没有课堂展示")
                        try await Task.sleep(nanoseconds: 850_000_000)
                        continue
                    case .stopped:
                        tiles.removeAll()
                        image = nil
                        note = boardString("白板端已停止共享")
                        return
                    }
                    // 推帧耗时包含等待下一帧，不能作为网络往返延时。
                    streamMetric = stream.metric
                    let elapsed = DispatchTime.now().uptimeNanoseconds - started
                    // 以本次预览为界，静止响应不增加解码帧数。
                    let tick = DispatchTime.now().uptimeNanoseconds
                    if tick - sampledAt >= 1_500_000_000 {
                        receivedFPS = Int((Double(newImages) * 1e9 / Double(tick - sampledAt)).rounded())
                        sampledAt = tick
                        newImages = 0
                    }
                    let sample = Double(elapsed) / 1_000_000
                    let smoothed = (average ?? sample) * 0.8 + sample * 0.2
                    average = smoothed
                    frameMillis = Int(sample.rounded())
                    meanMillis = Int(smoothed.rounded())
                    // 主预览按整帧周期调速，与 Android PreviewPacer 同步。只有 F3|same 累加静止次数。
                    // 直连授权失效后恢复中转节奏。先比较再减耗时，防止慢帧造成 UInt64 下溢。
                    let interactive = pacing.interactive
                    if stream.active {
                        try await Task.sleep(nanoseconds: 2_000_000)
                        continue
                    }
                    if board.hasDirectPreview(room) && continuous {
                        // 配对码只接收完整的课堂展示图，保留原有的 50 毫秒周期。
                        let moving = room.base.scheme == "http" ? 50 : (original ? (interactive ? 33 : 40) : (interactive ? 25 : 33))
                        let interval = unchangedFrames >= 6 ? (interactive ? 80 : 180)
                            : unchangedFrames >= 3 ? (interactive ? 50 : 90) : moving
                        let period = UInt64(interval) * 1_000_000
                        try await sleepPaced(max(5_000_000, period > elapsed ? period - elapsed : 0), wasInteractive: interactive)
                        continue
                    }
                    // 订阅由服务器限速。HTTPS 回退及小窗仍按本地周期读取。
                    if continuous && board.receivingStream {
                        try await Task.sleep(nanoseconds: 5_000_000)
                        continue
                    }
                    if continuous {
                        let millis = interactive ? (unchangedFrames >= 6 ? 190 : 110)
                            : (unchangedFrames >= 6 ? 900 : unchangedFrames >= 3 ? 500 : 230)
                        let period = UInt64(millis) * 1_000_000
                        try await sleepPaced(max(25_000_000, period > elapsed ? period - elapsed : 0), wasInteractive: interactive)
                        continue
                    }
                    let viewingDelay: UInt64 = unchangedFrames >= 5 ? 1_200_000_000 : unchangedFrames >= 2 ? 750_000_000 : 450_000_000
                    let target = viewingDelay
                    // 先比较再减，避免慢请求触发无符号下溢。保留最短间隔防止重试过密。
                    try await sleepPaced(max(80_000_000, target > elapsed ? target - elapsed : 0), wasInteractive: interactive)
                } catch PreviewFailure.denied {
                    guard !Task.isCancelled else { return }
                    tiles.removeAll()
                    image = nil
                    recovering = false
                    note = boardString("请重新登录并核对这个教室的访问权限")
                    return
                } catch {
                    guard !Task.isCancelled else { return }
                    if hash != nil { hash = "00000000" }
                    stream.close()
                    if error is CancellationError { continue }
                    failures = min(failures + 1, 3)
                    recovering = true
                    note = error is PreviewFailure ? boardString("画面数据异常，正在重试") : error.localizedDescription
                    let retry = (pacing.interactive ? [200_000_000, 450_000_000, 900_000_000] : [600_000_000, 1_200_000_000, 2_400_000_000])[failures - 1]
                    do { try await sleepPaced(UInt64(retry), wasInteractive: pacing.interactive) } catch { return }
                }
            }
        }
        .onDisappear {
            tiles.removeAll(); image = nil; lastPhotoTranslation = .zero; ripplePos = nil; recovering = false
            onViewportChange?(CGRect(x: 0, y: 0, width: 1, height: 1))
        }
    }
    private var canvas: some View {
        GeometryReader { geo in
            ZStack {
                Color.black
                if let image {
                    let frame = pictureRect(image, in: geo.size)
                    previewLayers(image, frame: frame)
                    if !penLiveNorm.isEmpty {
                        Canvas { ctx, _ in
                            let pw = max(2, CGFloat(RemotePacket.penWidths[max(0, min(RemotePacket.penWidths.count - 1, penWidthIdx))]) * frame.height / 1080)
                            let color = RemotePacket.penColor(penColorIdx)
                            if penLiveNorm.count == 1 {
                                let cx = frame.minX + penLiveNorm[0].x * frame.width
                                let cy = frame.minY + penLiveNorm[0].y * frame.height
                                ctx.fill(Path(ellipseIn: CGRect(x: cx - pw / 2, y: cy - pw / 2, width: pw, height: pw)), with: .color(color))
                            } else {
                                var path = Path()
                                for (idx, pt) in penLiveNorm.enumerated() {
                                    let p = CGPoint(x: frame.minX + pt.x * frame.width, y: frame.minY + pt.y * frame.height)
                                    if idx == 0 { path.move(to: p) } else { path.addLine(to: p) }
                                }
                                ctx.stroke(path, with: .color(color), style: StrokeStyle(lineWidth: pw, lineCap: .round, lineJoin: .round))
                            }
                        }
                        .allowsHitTesting(false)
                    }
                }
                else {
                    VStack(spacing: 10) {
                        Image(systemName: "display").font(.title2)
                        Text(note).font(.footnote).multilineTextAlignment(.center)
                    }
                    .foregroundStyle(.white.opacity(0.82))
                    .padding(20)
                }
                if let ripplePos {
                    Circle()
                        .stroke(Color.blue, lineWidth: 2.5)
                        .background(Circle().fill(Color.blue.opacity(0.25)))
                        .frame(width: 28, height: 28)
                        .position(ripplePos)
                        .allowsHitTesting(false)
                }
            }
            .overlay(alignment: .topLeading) {
                if recovering && image != nil {
                    Label(boardString("正在重连"), systemImage: "arrow.clockwise")
                        .font(.caption)
                        .foregroundStyle(.white)
                        .padding(.horizontal, 10).padding(.vertical, 6)
                        .background(.black.opacity(0.75), in: Capsule())
                        .padding(10)
                        .allowsHitTesting(false)
                }
            }
            .clipped()
            .contentShape(Rectangle())
            .gesture(DragGesture(minimumDistance: onPhotoDrag == nil ? 3 : 7)
                .updating($translation) { value, current, _ in
                    if localViewport && !remoteControl { current = value.translation }
                }
                .onChanged { value in
                    sendPhotoMovement(value.translation, size: geo.size)
                }
                .onEnded { value in
                    if localViewport, let image {
                        pan = clampedPan(CGSize(width: pan.width + value.translation.width,
                                               height: pan.height + value.translation.height),
                                         image: image, size: geo.size, scale: zoom)
                        reportViewport(size: geo.size)
                    } else {
                        sendPhotoMovement(value.translation, size: geo.size)
                    }
                    lastPhotoTranslation = .zero
                }, including: !remoteControl && !penMode && (localViewport || onPhotoDrag != nil) ? .all : .none)
            .simultaneousGesture(MagnificationGesture()
                .updating($pinch) { value, current, _ in current = value }
                .onEnded {
                    zoom = min(4, max(1, zoom * $0))
                    if let image {
                        pan = clampedPan(pan, image: image, size: geo.size, scale: zoom)
                        reportViewport(size: geo.size)
                    }
                }, including: localViewport && !remoteControl && !penMode ? .all : .none)
            .overlay {
                if penMode {
                    PenSurface(ready: image != nil && !recovering && phase == .active,
                               onBegin: { beginPen($0, size: geo.size) },
                               onMove: { movePen($0, size: geo.size) },
                               onEnd: { endPen() },
                               transform: { adjustViewport($0, $1, $2, size: geo.size) })
                        .frame(width: geo.size.width, height: geo.size.height)
                } else if remoteControl {
                    ControlSurface(ready: image != nil && !recovering && phase == .active,
                                   single: { handleRemoteGesture($0, $1, size: geo.size) },
                                   transform: { adjustViewport($0, $1, $2, size: geo.size) })
                        .frame(width: geo.size.width, height: geo.size.height)
                }
            }
            .overlay(alignment: .topLeading) {
                if localViewport && showZoomControls && !recovering, let pixels = image?.cgImage {
                    Text("\(pixels.width) × \(pixels.height) · \(frameMillis) ms · ≈\(meanMillis) ms\(receivedFPS.map { " · \($0) fps" } ?? "")\(streamMetric)")
                        .font(.caption.monospacedDigit()).foregroundStyle(.white)
                        .lineLimit(2).multilineTextAlignment(.leading)
                        .padding(.horizontal, 8).padding(.vertical, 4)
                        .background(.black.opacity(0.74), in: RoundedRectangle(cornerRadius: 10)).padding(8)
                        .allowsHitTesting(false)
                }
            }
            .overlay(alignment: .top) {
                // 内嵌与全屏共用提示层。回执不改变画布尺寸，也不截获下一次点击。
                if !inputStatus.isEmpty {
                    Text(inputStatus).font(.caption.weight(.semibold))
                        .foregroundStyle(inputStatus == boardString("白板已确认") ? Color.green : Color.orange)
                        .multilineTextAlignment(.center).padding(8)
                        .background(.black.opacity(0.85), in: RoundedRectangle(cornerRadius: 10))
                        .padding(.top, 38).allowsHitTesting(false)
                }
            }
            .overlay(alignment: .bottom) {
                if localViewport && showZoomControls && !remoteControl && !penMode && toolDeck == nil, let image {
                    // 黑边够宽时提供三键，画面铺满时折成菜单，不为缩放常驻空行。
                    if geo.size.height - pictureRect(image, in: geo.size).maxY >= 52 && geo.size.width >= 180 {
                        HStack(spacing: 2) { zoomButtons(in: geo.size) }
                            .buttonStyle(BoardPressStyle(.plain)).foregroundStyle(.white)
                            .background(Color(white: 0.14), in: Capsule())
                            .padding(.bottom, 4)
                    } else {
                        let maxShiftX = max(0, geo.size.width - 56)
                        let maxShiftY = max(0, geo.size.height - 56)
                        let ox = min(0, max(-maxShiftX, zoomMenuOffset.width + zoomMenuDrag.width))
                        let oy = min(0, max(-maxShiftY, zoomMenuOffset.height + zoomMenuDrag.height))
                        Menu {
                            zoomButtons(in: geo.size)
                        } label: {
                            Image(systemName: "plus.magnifyingglass").foregroundStyle(.white)
                                .frame(width: 44, height: 44).background(.black.opacity(0.65), in: Circle())
                        }
                        .accessibilityLabel(boardString("缩放画面（可拖动位置）"))
                        .padding(6)
                        .offset(x: ox, y: oy)
                        .highPriorityGesture(
                            DragGesture(minimumDistance: 6)
                                .updating($zoomMenuDrag) { value, state, _ in state = value.translation }
                                .onEnded { value in
                                    let nx = zoomMenuOffset.width + value.translation.width
                                    let ny = zoomMenuOffset.height + value.translation.height
                                    zoomMenuOffset = CGSize(width: min(0, max(-maxShiftX, nx)),
                                                            height: min(0, max(-maxShiftY, ny)))
                                }
                        )
                        .frame(maxWidth: .infinity, alignment: .trailing)
                    }
                }
            }
            .onChange(of: geo.size) { next in reportViewport(size: next) }
        }
        .clipped()
    }

    private func fittedSize(_ image: UIImage, in size: CGSize, zoom: CGFloat) -> CGSize {
        let scale = min(size.width / image.size.width, size.height / image.size.height) * zoom
        return CGSize(width: image.size.width * scale, height: image.size.height * scale)
    }

    private func clampedPan(_ offset: CGSize, image: UIImage, size: CGSize, scale: CGFloat) -> CGSize {
        let fitted = fittedSize(image, in: size, zoom: scale)
        let x = max(0, (fitted.width - size.width) / 2)
        let y = max(0, (fitted.height - size.height) / 2)
        return CGSize(width: min(x, max(-x, offset.width)), height: min(y, max(-y, offset.height)))
    }

    private func pictureRect(_ image: UIImage, in size: CGSize) -> CGRect {
        let scale = min(4, max(1, zoom * pinch))
        let fitted = fittedSize(image, in: size, zoom: scale)
        let offset = clampedPan(CGSize(width: pan.width + translation.width, height: pan.height + translation.height),
                               image: image, size: size, scale: scale)
        return CGRect(x: (size.width - fitted.width) / 2 + offset.width,
                      y: (size.height - fitted.height) / 2 + offset.height,
                      width: fitted.width, height: fitted.height)
    }

    private func changeZoom(_ requested: CGFloat, size: CGSize) {
        guard let image else { return }
        zoom = min(4, max(1, requested))
        pan = clampedPan(pan, image: image, size: size, scale: zoom)
        reportViewport(size: size)
    }

    private func visibleNormalizedRect(_ image: UIImage, in size: CGSize) -> CGRect {
        let rect = pictureRect(image, in: size)
        guard rect.width > 0, rect.height > 0 else { return CGRect(x: 0, y: 0, width: 1, height: 1) }
        let minX = min(1, max(0, -rect.minX / rect.width))
        let maxX = min(1, max(minX, (size.width - rect.minX) / rect.width))
        let minY = min(1, max(0, -rect.minY / rect.height))
        let maxY = min(1, max(minY, (size.height - rect.minY) / rect.height))
        return CGRect(x: minX, y: minY, width: maxX - minX, height: maxY - minY)
    }

    private func reportViewport(size: CGSize) {
        guard let image else { return }
        onViewportChange?(visibleNormalizedRect(image, in: size))
    }

    private func mapPoint(_ pt: CGPoint, size: CGSize, clamp: Bool = false) -> (UInt16, UInt16)? {
        guard let image, image.size.width > 0, image.size.height > 0 else { return nil }
        let rect = pictureRect(image, in: size)
        guard rect.width > 0, rect.height > 0 else { return nil }
        let nx = (pt.x - rect.minX) / rect.width, ny = (pt.y - rect.minY) / rect.height
        guard clamp || (nx >= 0 && nx <= 1 && ny >= 0 && ny <= 1) else { return nil }
        return (UInt16((min(1, max(0, nx)) * 65535).rounded()),
                UInt16((min(1, max(0, ny)) * 65535).rounded()))
    }
    private func showRipple(_ pt: CGPoint) {
        ripplePos = pt
        Task {
            try? await Task.sleep(nanoseconds: 240_000_000)
            if ripplePos == pt { ripplePos = nil }
        }
    }
    // 指尖中点下方的白板像素随中点移动。显示和触控统一使用 pictureRect，横屏也按本地坐标计算。
    private func adjustViewport(_ from: CGPoint, _ to: CGPoint, _ ratio: CGFloat, size: CGSize) {
        guard let image, !recovering, ratio.isFinite, ratio > 0 else { return }
        let rect = pictureRect(image, in: size)
        let next = min(4, max(1, zoom * ratio))
        let factor = next / zoom
        let shift = CGSize(width: to.x - (from.x - rect.midX) * factor - size.width / 2,
                           height: to.y - (from.y - rect.midY) * factor - size.height / 2)
        pan = clampedPan(shift, image: image, size: size, scale: next)
        zoom = next
        reportViewport(size: size)
    }

    private func handleRemoteGesture(_ origin: CGPoint, _ location: CGPoint, size: CGSize) {
        guard !recovering, let start = mapPoint(origin, size: size) else { return }
        let end = mapPoint(location, size: size, clamp: true) ?? start
        showRipple(location)
        let dist = hypot(location.x - origin.x, location.y - origin.y)
        if clickMode == 71 || (clickMode == 76 && dist > 12) {
            onRemoteSend?(RemotePacket.drag(start.0, start.1, end.0, end.1))
            return
        }
        onRemoteSend?(RemotePacket.mouse(clickMode, end.0, end.1))
    }

    private func flushPen(force: Bool) {
        guard !penBuf.isEmpty else { return }
        let now = DispatchTime.now().uptimeNanoseconds
        if !force && penBuf.count < 16 && now &- penLastFlush < 75_000_000 { return }
        if let pkt = RemotePacket.penStroke(id: penStrokeId, colorIdx: penColorIdx, widthIdx: penWidthIdx, points: penBuf) {
            onRemoteSend?(pkt)
        }
        let last = penBuf.last!
        penBuf.removeAll(keepingCapacity: true)
        if !force { penBuf.append(last) }
        penLastFlush = now
    }

    private func beginPen(_ pt: CGPoint, size: CGSize) {
        guard !recovering, let mapped = mapPoint(pt, size: size) else { return }
        penClearTask?.cancel()
        penStrokeId = penStrokeId == UInt16.max ? 1 : penStrokeId + 1
        penBuf = [mapped]
        penLiveNorm = [CGPoint(x: CGFloat(mapped.0) / 65535, y: CGFloat(mapped.1) / 65535)]
        penLastFlush = DispatchTime.now().uptimeNanoseconds
    }

    private func movePen(_ pt: CGPoint, size: CGSize) {
        guard !recovering, !penLiveNorm.isEmpty, let mapped = mapPoint(pt, size: size, clamp: true) else { return }
        if let prev = penBuf.last {
            let dx = abs(Int(mapped.0) - Int(prev.0))
            let dy = abs(Int(mapped.1) - Int(prev.1))
            if dx + dy < 80 { return }
        }
        penBuf.append(mapped)
        penLiveNorm.append(CGPoint(x: CGFloat(mapped.0) / 65535, y: CGFloat(mapped.1) / 65535))
        flushPen(force: false)
    }

    private func endPen() {
        flushPen(force: true)
        penClearTask?.cancel()
        penClearTask = Task { @MainActor in
            try? await Task.sleep(nanoseconds: 450_000_000)
            if !Task.isCancelled { penLiveNorm.removeAll() }
        }
    }
    // 手势给出的是当前预览中的位移，先按画面尺寸换算，再交给白板调整已展示的图片。
    // 这里只调整白板已展示图片的位置，不重新编码或上传媒体。
    private func sendPhotoMovement(_ translation: CGSize, size: CGSize) {
        guard let onPhotoDrag, let image, !recovering else { return }
        let fitted = fittedSize(image, in: size, zoom: 1)
        guard fitted.width > 0, fitted.height > 0 else { return }
        let dx = (translation.width - lastPhotoTranslation.width) * 10_000 / fitted.width
        let dy = (translation.height - lastPhotoTranslation.height) * 10_000 / fitted.height
        lastPhotoTranslation = translation
        guard dx != 0 || dy != 0 else { return }
        onPhotoDrag(CGSize(width: dx, height: dy))
    }
}
@MainActor struct InlineBoard: View {
    @ObservedObject var board:BoardControl
    let room:Connection
    var active = true
    @State private var expanded=false
    var body:some View {
        DisclosureGroup(boardString("白板实时画面"),isExpanded:$expanded) {
            if expanded && active {
                HDCanvas(board: board, room: room)
                    .aspectRatio(16 / 9, contentMode: .fit)
                    .clipShape(RoundedRectangle(cornerRadius: 12))
            }
        }.onDisappear {expanded=false}
    }
}
enum BoardPhotoAdjustment {
    case move(CGSize)
    case zoom(String)

    var payload: Data {
        switch self {
        case .zoom(let command): return Data(command.utf8)
        case .move(let offset):
            let x = Int16(min(10_000, max(-10_000, offset.width)).rounded())
            let y = Int16(min(10_000, max(-10_000, offset.height)).rounded())
            return Data([80, UInt8(truncatingIfNeeded: x), UInt8(truncatingIfNeeded: x >> 8),
                         UInt8(truncatingIfNeeded: y), UInt8(truncatingIfNeeded: y >> 8)])
        }
    }
}

@MainActor struct BoardPhotoPanel: View {
    @ObservedObject var board: BoardControl
    let room: Connection
    @Environment(\.dismiss) private var dismiss
    @Environment(\.verticalSizeClass) private var verticalSize
    @ObservedObject var live: SpeechSession
    @State private var pending: [BoardPhotoAdjustment] = []
    @State private var worker: Task<Void, Never>?
    @State private var note = ""
    @State private var photoSocket: URLSessionWebSocketTask?
    @State private var lastPhotoSocketUse = 0.0
    @State private var confirmedPhoto: (revision: Int, time: TimeInterval)?
    @State private var retryPhotoSocketAt = 0.0

    var body: some View {
        NavigationStack {
            VStack(spacing: 10) {
                HDCanvas(board: board, room: room, onPhotoDrag: { enqueue(.move($0)) })
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .clipShape(RoundedRectangle(cornerRadius: 14))
                    .accessibilityLabel(boardString("白板上的图片"))
                VStack(spacing: 8) {
                    HStack(spacing: 6) {
                        adjustmentButton(boardString("向左移动"), icon: "arrow.left", action: .move(CGSize(width: -500, height: 0)))
                        adjustmentButton(boardString("向上移动"), icon: "arrow.up", action: .move(CGSize(width: 0, height: -500)))
                        adjustmentButton(boardString("向下移动"), icon: "arrow.down", action: .move(CGSize(width: 0, height: 500)))
                        adjustmentButton(boardString("向右移动"), icon: "arrow.right", action: .move(CGSize(width: 500, height: 0)))
                    }
                    ViewThatFits(in: .horizontal) {
                        zoomControls(iconOnly: false).fixedSize(horizontal: true, vertical: false)
                        zoomControls(iconOnly: true)
                    }
                    if !note.isEmpty || verticalSize != .compact {
                        Text(note.isEmpty ? boardString("拖动预览或点方向键，移动白板上的图片。") : note)
                            .font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center)
                    }
                }
                .frame(maxWidth: .infinity)
            }
            .padding(12)
            .background { BoardBackdrop() }
            .boardBar().navigationTitle(boardString("调整白板图片"))
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    if live.active {
                        Button(role: .destructive) { live.stop() } label: {
                            Label(boardString("结束讲话"), systemImage: "stop.circle.fill")
                        }.tint(.red)
                    }
                }
            }
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button(boardString("完成")) { dismiss() } } }
            .onDisappear {
                worker?.cancel()
                confirmedPhoto = nil
                pending.removeAll()
                closePhotoSocket()
            }
        }
    }

    private func zoomControls(iconOnly: Bool) -> some View {
        HStack(spacing: 6) {
            adjustmentButton(boardString("左旋"), icon: "rotate.left", action: .zoom("L"), iconOnly: iconOnly)
            adjustmentButton(boardString("右旋"), icon: "rotate.right", action: .zoom("R"), iconOnly: iconOnly)
            adjustmentButton(boardString("缩小"), icon: "minus", action: .zoom("-"), iconOnly: iconOnly)
            adjustmentButton(boardString("适应并居中"), icon: "arrow.down.right.and.arrow.up.left", action: .zoom("="), iconOnly: iconOnly)
            adjustmentButton(boardString("放大"), icon: "plus", action: .zoom("+"), iconOnly: iconOnly)
        }
    }

    private func adjustmentButton(_ title: String, icon: String, action: BoardPhotoAdjustment, iconOnly: Bool = true) -> some View {
        Button { enqueue(action) } label: {
            Group {
                if iconOnly { Image(systemName: icon) }
                else { Label(title, systemImage: icon) }
            }.frame(minWidth: 24)
        }
        .buttonStyle(BoardPressStyle(.bordered))
        .accessibilityLabel(title)
    }

    private func closePhotoSocket() {
        photoSocket?.cancel(with: .goingAway, reason: nil)
        photoSocket = nil
    }

    private func move(_ payload: Data, revision: Int) async throws -> String {
        if revision >= LocalBoardRoute.revisionBase {
            closePhotoSocket()
            return try await board.call(room, "scene", revision: revision, payload: payload, observing: true)
        }
        let tick = ProcessInfo.processInfo.systemUptime
        if tick - lastPhotoSocketUse > 20 { closePhotoSocket() }
        if photoSocket == nil, tick >= retryPhotoSocketAt, let candidate = board.openPhotoSocket(room) {
            photoSocket = candidate
            do {
                guard case .string("photo1") = try await candidate.receive() else {
                    throw BoardError(boardString("无法连接白板。"))
                }
            } catch {
                closePhotoSocket()
                retryPhotoSocketAt = tick + 30
                try Task.checkCancellation()
            }
        }
        guard let socket = photoSocket else {
            return try await board.call(room, "scene", revision: revision, payload: payload, observing: true)
        }
        var value = UInt32(revision).bigEndian
        let frame = withUnsafeBytes(of: &value) { Data($0) } + payload
        do {
            try await socket.send(.data(frame))
            guard case .string(let packet) = try await socket.receive(),
                  packet.hasPrefix("200|") else {
                throw BoardError(boardString("白板的图片展示已经改变。"))
            }
            lastPhotoSocketUse = ProcessInfo.processInfo.systemUptime
            return String(packet.dropFirst(4))
        } catch {
            closePhotoSocket()
            throw error
        }
    }

    private func enqueue(_ adjustment: BoardPhotoAdjustment) {
        // 单包坐标上限为一屏，超过时保留为两次位移，避免序列化时截掉余量。
        if case let .move(delta) = adjustment, case let .move(previous)? = pending.last,
           abs(previous.width + delta.width) <= 10_000, abs(previous.height + delta.height) <= 10_000 {
            pending[pending.count-1] = .move(CGSize(width: previous.width+delta.width, height: previous.height+delta.height))
        } else if pending.count < 8 {
            pending.append(adjustment)
        }
        guard worker == nil, !pending.isEmpty else { return }
        worker = Task {
            defer { worker = nil }
            do {
                // 连续移动只用白板刚确认的版本，减少每次移动前的查询。冲突时丢弃队列，不重放到新图片。
                var revision: Int
                if let saved = confirmedPhoto, ProcessInfo.processInfo.systemUptime - saved.time < 0.35 {
                    revision = saved.revision
                } else {
                    let status = try await board.call(room, "status", observing: true).components(separatedBy: "|")
                    guard status.count == 2, status[0] == "photo", let current = Int(status[1]) else {
                        throw BoardError(boardString("请先确认白板正在展示图片。"))
                    }
                    revision = current
                }
                note = ""
                while !pending.isEmpty {
                    try Task.checkCancellation()
                    let command = pending.removeFirst()
                    let raw: String
                    if case .move = command {
                        raw = try await move(command.payload, revision: revision)
                    } else {
                        raw = try await board.call(room, "scene", revision: revision,
                                                   payload: command.payload, observing: true)
                    }
                    let reply = raw.components(separatedBy: "|")
                    guard reply.count == 2, reply[0] == "photo", let next = Int(reply[1]) else {
                        throw BoardError(boardString("白板的图片展示已经改变。"))
                    }
                    try Task.checkCancellation()
                    revision = next
                    confirmedPhoto = (next, ProcessInfo.processInfo.systemUptime)
                }
            } catch {
                confirmedPhoto = nil
                pending.removeAll()
                if !Task.isCancelled && !(error is CancellationError) { note = error.localizedDescription }
            }
        }
    }
}

// Ask the scene that owns the preview to rotate. BoardViewport keeps its
// rotated layout for windows that cannot enter landscape.
@MainActor struct BoardLandscapeRequest: UIViewRepresentable {
    final class Anchor: UIView {
        private weak var scene: UIWindowScene?
        private var restorePortrait = false

        override func didMoveToWindow() {
            super.didMoveToWindow()
            guard let window, let scene = window.windowScene, self.scene !== scene else { return }
            self.scene = scene
            DispatchQueue.main.async { [weak self, weak scene] in
                guard let self, let scene, self.window?.windowScene === scene,
                      scene.interfaceOrientation.isPortrait else { return }
                self.restorePortrait = true
                self.window?.rootViewController?.setNeedsUpdateOfSupportedInterfaceOrientations()
                scene.requestGeometryUpdate(.iOS(interfaceOrientations: .landscape))
            }
        }

        func restore() {
            guard let scene, restorePortrait else { return }
            self.scene = nil
            restorePortrait = false
            DispatchQueue.main.async { [weak scene] in
                guard let scene, scene.interfaceOrientation.isLandscape else { return }
                scene.requestGeometryUpdate(.iOS(interfaceOrientations: .portrait))
            }
        }
    }

    func makeUIView(context: Context) -> Anchor {
        let anchor = Anchor()
        anchor.isUserInteractionEnabled = false
        return anchor
    }

    func updateUIView(_ uiView: Anchor, context: Context) {}

    static func dismantleUIView(_ uiView: Anchor, coordinator: ()) {
        uiView.restore()
    }
}

@MainActor struct BoardViewport: View {
    @Environment(\.boardFamily) private var boardFamily
    @ObservedObject var board:BoardControl
    @ObservedObject var listening: BoardListening
    let room: Connection
    @Binding var remoteControl: Bool
    @Binding var penMode: Bool
    @Binding var penColorIdx: Int
    @Binding var penWidthIdx: Int
    @Binding var clickMode: UInt8
    @Binding var remoteStatus: String
    let sendRemote: (Data) -> Void
    var scrollTarget: () -> (UInt16, UInt16) = { (32768, 32768) }
    var onViewportChange: ((CGRect) -> Void)? = nil
    @AppStorage("teacher.preview.showBar") private var showBar = true
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var showTextAlert = false
    @Environment(\.dismiss) private var dismiss
    private var canRemote: Bool { room.base.scheme == "https" }
    var body:some View {
        GeometryReader { g in
            let portrait=g.size.height>g.size.width
            VStack(spacing: 0) {
                HDCanvas(board:board,room:room,localViewport:true,showZoomControls:showBar,remoteControl:remoteControl,penMode:penMode,penColorIdx:penColorIdx,penWidthIdx:penWidthIdx,clickMode:clickMode,onRemoteSend:sendRemote,onViewportChange:onViewportChange,inputStatus:remoteStatus,
                         toolDeck: penMode ? AnyView(PenDeckBar(colorIdx: $penColorIdx, widthIdx: $penWidthIdx, send: sendRemote))
                            : remoteControl ? AnyView(RemoteDeckBar(clickMode: $clickMode, send: sendRemote, scrollTarget: scrollTarget, onText: { showTextAlert = true }, landscape: true)) : nil)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                if showBar {
                    VStack(spacing: 6) {
                        if !listening.status.isEmpty {
                            Text(listening.status)
                                .font(.caption).foregroundStyle(.white).lineLimit(1)
                        }
                        HStack(spacing: 8) {
                            if canRemote { BoardListeningControls(listening: listening, board: board, room: room) }
                            Spacer(minLength: 0)
                            if canRemote {
                                Button(remoteControl ? boardString("切回浏览") : boardString("操控白板")) {
                                    remoteControl.toggle()
                                    if remoteControl { penMode = false }
                                    remoteStatus = ""
                                }
                                .buttonStyle(BoardPressStyle(.prominent)).tint(remoteControl ? BoardPalette.active : boardFamily.action)
                            }
                            if canRemote {
                                Button(penMode ? boardString("退出画笔") : boardString("画笔")) {
                                    penMode.toggle()
                                    if penMode { remoteControl = false }
                                    remoteStatus = ""
                                }
                                .buttonStyle(BoardPressStyle(.prominent)).tint(penMode ? Color.orange : Color(white: 0.28))
                            }
                            Button(boardString("隐藏工具栏")) {
                                withAnimation(reduceMotion ? nil : .easeInOut(duration: 0.2)) { showBar = false }
                            }
                            .buttonStyle(BoardPressStyle(.bordered)).tint(.white)
                            Button { dismiss() } label: { Image(systemName: "xmark") }
                                .buttonStyle(BoardPressStyle(.bordered)).tint(.white).accessibilityLabel(boardString("结束预览"))
                        }.controlSize(.small)
                    }
                    .padding(.horizontal, 12).padding(.vertical, 6)
                    .background(BoardPalette.mediaBar)
                }
            }
            .frame(width: portrait ? g.size.height : g.size.width,
                   height: portrait ? g.size.width : g.size.height)
            .overlay(alignment: .topTrailing) {
                if !showBar {
                    Button {
                        withAnimation(reduceMotion ? nil : .easeInOut(duration: 0.2)) { showBar = true }
                    } label: {
                        Label(boardString("显示工具栏"), systemImage: "slider.horizontal.3")
                            .font(.subheadline.weight(.semibold))
                            .padding(.horizontal, 14)
                            .frame(minHeight: 44)
                            .foregroundStyle(.white)
                            .background(BoardPalette.mediaBar.opacity(0.95), in: Capsule())
                    }
                    .buttonStyle(BoardPressStyle(.plain))
                    .padding(12)
                }
            }
            .rotationEffect(.degrees(portrait ? 90 : 0))
            .position(x: g.size.width / 2, y: g.size.height / 2)
            .animation(nil, value: portrait)
        }
        .background(Color.black.ignoresSafeArea())
        .background { BoardLandscapeRequest() }
        .sheet(isPresented: $showTextAlert) {
            BoardRemoteEditor(send: sendRemote).presentationDetents([.medium, .large])
        }
    }
}
