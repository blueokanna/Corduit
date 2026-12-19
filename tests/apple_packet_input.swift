import Foundation

@main
struct PacketInputTest {
    static func main() {
        let packets = (0..<300).map { Data([UInt8(truncatingIfNeeded: $0)]) }
        let families = (0..<300).map { NSNumber(value: $0) }
        var batch = PacketInput(packets, families)
        var received = [Int]()
        func accept(_ packet: Data, _ family: NSNumber) -> Int32 {
            precondition(packet == packets[family.intValue])
            received.append(family.intValue)
            return 1
        }
        precondition(batch.drain(accept) == .more && received.count == 128)
        precondition(batch.drain(accept) == .more && received.count == 256)
        precondition(batch.drain(accept) == .done && received == Array(0..<300))
        precondition(batch.dropped == 0)

        var blocked = PacketInput(Array(packets.prefix(6)), Array(families.prefix(5)))
        var attempts = [Int]()
        func submit(_ packet: Data, _ family: NSNumber) -> Int32 {
            let i = family.intValue
            attempts.append(i)
            if i == 1 || (i == 2 && attempts.count < 7) { return 0 }
            return i == 3 ? -1 : 1
        }
        for _ in 0..<4 { precondition(blocked.drain(submit) == .retry) }
        precondition(blocked.drain(submit) == .done)
        precondition(attempts == [0, 1, 1, 1, 2, 2, 2, 3, 4])
        precondition(blocked.dropped == 3)
    }
}
