// 音频回调与发送循环共享缓冲，优先保留近期样本以限制积压延迟。
import Foundation
import AVFoundation

final class CallMicrophonePackets {
    private let lock = NSLock()
    private var pending = Data()

    func append(_ data: Data) {
        lock.lock()
        defer { lock.unlock() }
        pending.append(data)
        if pending.count > 12800 { pending.removeFirst(pending.count - 12800) }
    }

    func take() -> Data {
        lock.lock()
        defer { lock.unlock() }
        let output = pending
        pending = Data()
        return output
    }
}

func makeVoicePCMBuffer(_ pcm: Data, format: AVAudioFormat) -> AVAudioPCMBuffer? {
    guard !pcm.isEmpty, pcm.count.isMultiple(of: 2) else { return nil }
    let count = pcm.count / 2
    guard let buffer = AVAudioPCMBuffer(pcmFormat: format, frameCapacity: AVAudioFrameCount(count)),
          let destination = buffer.floatChannelData?[0] else { return nil }
    buffer.frameLength = AVAudioFrameCount(count)
    pcm.withUnsafeBytes { (source: UnsafeRawBufferPointer) in
        for i in 0..<count {
            let bits = UInt16(source[2 * i]) | (UInt16(source[2 * i + 1]) << 8)
            destination[i] = Float(Int16(bitPattern: bits)) / 32768
        }
    }
    return buffer
}

final class SpeechPackets {
    private var phase = 0.0, sum = 0.0
    private var samples = 0
    private var data = Data()
    private let packetBytes: Int
    init(packetBytes: Int = 12800) { self.packetBytes = packetBytes }
    // 将任意采样率（含 8 kHz 蓝牙 HFP 或 48 kHz 机内麦）重采样为 16 kHz 单声道 16-bit PCM。
    func consume(_ buffer: AVAudioPCMBuffer, rate: Double, emit: (Data) -> Void) {
        guard rate.isFinite, rate >= 8000, let values = buffer.floatChannelData?[0] else { return }
        for i in 0..<Int(buffer.frameLength) {
            sum += Double(values[i]); samples += 1; phase += 16000
            guard phase >= rate else { continue }
            // 8 kHz 输入时同一样本要发出两次。先求均值再清空计数，防止第二次循环出现 0/0。
            let mean = sum / Double(samples)
            sum = 0; samples = 0
            var value = Int16((min(1, max(-1, mean.isFinite ? mean : 0)) * 32767).rounded()).littleEndian
            while phase >= rate {
                phase -= rate
                withUnsafeBytes(of:&value) { data.append(contentsOf:$0) }
                if data.count == packetBytes { emit(data); data = Data() }
            }
        }
    }
}
