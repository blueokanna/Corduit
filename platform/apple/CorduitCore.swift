import Foundation

/// Calls are synchronous and belong on the extension's lifecycle queue.
enum CorduitCore {
    enum Failure: Error { case start, openFlow, readFlow, writeFlow }

    private static let initialized: Void = corduit_init()

    static func start(profile: Data) throws {
        _ = initialized
        let result = profile.withUnsafeBytes { bytes in
            corduit_packet_flow_start_proxy(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
        }
        guard result == 0 else { throw Failure.start }
    }

    static func stop() {
        let response = corduit_call("stop_proxy", nil)
        defer { corduit_string_free(response.data) }
        if response.code != 0 { NSLog("Corduit engine shutdown failed") }
    }
}
