import Darwin
import Dispatch
import Foundation
import NetworkExtension

/// One immutable Rust session per pump. Only `reader` touches the scratch buffer.
/// The lifecycle queue serializes submissions, writes, rearming and shutdown.
final class PacketPump: @unchecked Sendable {
    private let queue: DispatchQueue
    private let reader = DispatchQueue(label: "Corduit.packet-reader", qos: .userInitiated)
    private let flow: NEPacketTunnelFlow
    private let id: UInt64
    private let mtu: Int
    private let failed: (CorduitCore.Failure) -> Void
    private var buffer = [UInt8](repeating: 0, count: Int(CORDUIT_PACKET_FLOW_BUFFER_SIZE))
    private var stopped = false
    private var dropped = 0

    init(queue: DispatchQueue, flow: NEPacketTunnelFlow, config: CorduitTunnelConfiguration,
         failed: @escaping (CorduitCore.Failure) -> Void) throws {
        self.queue = queue
        self.flow = flow
        self.failed = failed
        mtu = Int(config.mtu)
        id = corduit_packet_flow_start(config.mode, config.mtu)
        guard id != 0 else { throw CorduitCore.Failure.openFlow }
    }

    func start() {
        readInput()
        readReplies()
    }

    func stop() {
        stopped = true
        if corduit_packet_flow_stop(id) != 0 { NSLog("Corduit packet flow already closed or stop failed") }
        // Reader only ever posts asynchronously back to queue.
        reader.sync {}
        if dropped != 0 { NSLog("Corduit dropped %ld input packets", dropped) }
    }

    private static func family(_ packet: Data) -> NSNumber? {
        guard let first = packet.first else { return nil }
        switch first >> 4 {
        case 4: return NSNumber(value: AF_INET)
        case 6: return NSNumber(value: AF_INET6)
        default: return nil
        }
    }

    private func readInput() {
        flow.readPackets { [weak self] packets, protocols in
            guard let self else { return }
            let batch = zip(packets, protocols).prefix(128).compactMap { packet, family -> Data? in
                guard packet.count <= self.mtu, Self.family(packet) == family else { return nil }
                return packet
            }
            let discarded = packets.count - batch.count
            self.queue.async { [weak self] in
                guard let self, !self.stopped else { return }
                self.dropped += discarded
                self.submit(batch[...], retries: 2)
            }
        }
    }

    private func submit(_ batch: ArraySlice<Data>, retries: Int) {
        for index in batch.indices {
            let result = batch[index].withUnsafeBytes { bytes in
                corduit_packet_flow_submit(id, bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
            }
            if result == 0 {
                // Pause NE reads while the core drains. Retry the unsent suffix in order.
                let pending = batch[index...]
                queue.asyncAfter(deadline: .now() + .milliseconds(2)) { [weak self] in
                    guard let self, !self.stopped else { return }
                    if retries > 0 {
                        self.submit(pending, retries: retries - 1)
                    } else {
                        self.dropped += pending.count
                        self.readInput()
                    }
                }
                return
            }
            // Invalid packets are local drops. The reader detects a dead session.
            if result < 0 { dropped += 1 }
        }
        readInput()
    }

    private func readReplies() {
        reader.async { [self] in
            let batch = readBatch()
            queue.async { [weak self] in
                guard let self, !self.stopped else { return }
                guard let batch else { return self.failed(.readFlow) }
                if !batch.isEmpty {
                    let families = batch.compactMap(Self.family)
                    guard families.count == batch.count,
                          self.flow.writePackets(batch, withProtocols: families) else {
                        return self.failed(.writeFlow)
                    }
                }
                // No second batch may queue behind a slow NE writer.
                self.readReplies()
            }
        }
    }

    private func readBatch() -> [Data]? {
        var packets = [Data]()
        var size = 0
        while packets.count < 32 && size < 64 * 1024 {
            let count = buffer.withUnsafeMutableBufferPointer { bytes in
                corduit_packet_flow_read(id, bytes.baseAddress, bytes.count, packets.isEmpty ? 250 : 0)
            }
            if count < 0 { return nil }
            if count == 0 { break }
            packets.append(Data(buffer.prefix(Int(count))))
            size += Int(count)
        }
        return packets
    }
}
