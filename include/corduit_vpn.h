#ifndef CORDUIT_VPN_H
#define CORDUIT_VPN_H

#include <stdbool.h>
#include "corduit.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifdef __APPLE__
#define CORDUIT_PACKET_FLOW_BUFFER_SIZE 65535
/* One extension owns the process engine. Serialize lifecycle calls. Pass a
 * borrowed UTF-8 YAML/JSON profile with a loopback SOCKS5 or mixed inbound.
 * Disables native capture (tun.enable or general.tun.enable), preserving DNS
 * policy. Returns 0 on success or -1 on failure, rolling back partial startup.
 * Call corduit_init() first. */
int32_t corduit_packet_flow_start_proxy(const uint8_t *profile, size_t len);
/* Apply NEPacketTunnelNetworkSettings before opening the packet flow.
 * Modes 0, 1, 2 and 3 select profile, global, direct and rule routing.
 * Start returns a session ID, or zero on failure. Match the host MTU (>=1280).
 * After successful proxy startup always call corduit_call("stop_proxy", NULL)
 * on teardown, even if settings or flow startup fail. Stop any open flow and
 * drain its reader first. Free the returned response data. */
uint64_t corduit_packet_flow_start(int32_t mode, uint16_t mtu);
/* Pass one raw IP packet from readPackets. Returns 1 for accepted, 0 for a full
 * queue, or -1 for invalid input or a closed session. The bytes are borrowed. */
int32_t corduit_packet_flow_submit(uint64_t id, const uint8_t *data, size_t len);
/* Use one reader and a reusable buffer of at least 65535 bytes. Returns the IP
 * packet length, 0 on timeout (capped at 1000 ms), or -1 on error or shutdown.
 * Pass AF_INET or AF_INET6 to writePackets based on the IP version nibble. */
int32_t corduit_packet_flow_read(uint64_t id, uint8_t *out, size_t capacity, uint32_t timeout_ms);
/* Returns 0 on success. A stale session ID returns -1 and leaves the new flow intact. */
int32_t corduit_packet_flow_stop(uint64_t id);
/* Privileged hosts with a real utun. Supply a configured, borrowed control
 * socket and mode 1..3. Install the UID policy only with an active PF anchor.
 * Pass NULL and 0 to detach. Stop with disable_tun_mode before closing the fd. */
int32_t corduit_apple_utun_start(int32_t fd, int32_t mode);
int32_t corduit_apple_utun_uid_guard(const uint32_t *users, size_t count);
#if defined(__APPLE__) && defined(__ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__)
/* Private to a transparent proxy extension. Treat the returned credentials as
 * secrets. See the wire format in src/ffi/vpn.rs. Returns length or -1. */
int32_t corduit_transparent_endpoint(uint8_t *out, size_t capacity);
#endif
#endif

#ifdef __OHOS__
/* Dedicated extension process on API 22+. Call only after protectProcessNet
 * succeeds. The profile is borrowed UTF-8. Keep the host fd open until stop
 * returns zero. A zero session ID reports failed startup. */
uint64_t corduit_ohos_extension_start(int32_t fd, const uint8_t *profile, size_t len);
int32_t corduit_ohos_extension_stop(uint64_t id);
/* Report true only after protectProcessNet succeeds. Otherwise install a
 * thread-safe synchronous protect callback before starting the VPN. The fd is
 * borrowed. The callback must never close it or re-enter the registration API.
 * Stop the engine and unregister with NULL before unloading callback code. */
void corduit_ohos_process_protected(bool protected_process);
void corduit_ohos_set_protector(bool (*protect)(int32_t fd));
#endif

#ifdef __cplusplus
}
#endif

#if defined(__OBJC__) && defined(__APPLE__) && defined(__ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__)
#include "corduit_macos_proxy.h"
#endif

#endif
