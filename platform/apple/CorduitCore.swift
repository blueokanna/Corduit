import Foundation

/// Calls are synchronous and belong on the extension's lifecycle queue.
enum CorduitCore {
    enum Failure: Error { case start, openFlow, readFlow, writeFlow }

    private static let initialized: Void = corduit_init()

    static func start(profile: String) throws {
        let arguments = try JSONEncoder().encode(["yaml_config": profile])
        _ = initialized
        let response = String(decoding: arguments, as: UTF8.self).withCString {
            corduit_call("start_proxy_from_yaml", $0)
        }
        defer { corduit_string_free(response.data) }
        // The dispatcher can fail after installing the engine. Never include
        // its profile-dependent error text in VPN diagnostics.
        guard response.code == 0 else {
            stop()
            throw Failure.start
        }
    }

    static func stop() {
        let response = corduit_call("stop_proxy", nil)
        defer { corduit_string_free(response.data) }
        if response.code != 0 { NSLog("Corduit engine shutdown failed") }
    }
}
