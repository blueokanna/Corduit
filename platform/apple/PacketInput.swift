import Foundation

/// Retain just the current NE callback's arrays across queue turns and retries.
struct PacketInput: Sendable {
    enum Step { case done, more, retry }

    private let packets: [Data]
    private let protocols: [NSNumber]
    private var index = 0
    private var retries = 0
    private(set) var dropped = 0

    init(_ packets: [Data], _ protocols: [NSNumber]) {
        self.packets = packets
        self.protocols = protocols
    }

    mutating func drain(_ submit: (Data, NSNumber) -> Int32) -> Step {
        let end = min(index + 128, packets.count)
        while index < end {
            let result = index < protocols.count ? submit(packets[index], protocols[index]) : -1
            if result == 0 && retries < 2 {
                retries += 1
                return .retry
            }
            if result <= 0 { dropped += 1 }
            retries = 0
            index += 1
        }
        return index == packets.count ? .done : .more
    }
}
