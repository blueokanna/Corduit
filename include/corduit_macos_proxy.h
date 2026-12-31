#ifndef CORDUIT_MACOS_PROXY_H
#define CORDUIT_MACOS_PROXY_H

#import <NetworkExtension/NetworkExtension.h>

NS_ASSUME_NONNULL_BEGIN

/* Keep the macOS 12 flow API available to Swift 6 through its public Objective-C selectors. */
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static inline NENetworkRule *corduit_transparent_outbound_rule(void) NS_RETURNS_RETAINED {
    return [[NENetworkRule alloc] initWithRemoteNetwork:nil
                                          remotePrefix:0
                                          localNetwork:nil
                                           localPrefix:0
                                              protocol:NENetworkRuleProtocolAny
                                             direction:NETrafficDirectionOutbound];
}

static inline NENetworkRule *corduit_transparent_excluded_network(NSString *host,
                                                                 NSUInteger prefix) NS_RETURNS_RETAINED {
    NWHostEndpoint *network = [NWHostEndpoint endpointWithHostname:host port:@"0"];
    return [[NENetworkRule alloc] initWithDestinationNetwork:network prefix:prefix protocol:NENetworkRuleProtocolAny];
}

static inline NWEndpoint *corduit_transparent_tcp_endpoint(NEAppProxyTCPFlow *flow) {
    return flow.remoteEndpoint;
}

static inline NSString * _Nullable corduit_transparent_endpoint_host(id endpoint,
                                                                      NSString * _Nullable * _Nonnull port) {
    if (![endpoint isKindOfClass:[NWHostEndpoint class]]) {
        return nil;
    }
    NWHostEndpoint *host = (NWHostEndpoint *)endpoint;
    *port = host.port;
    return host.hostname;
}

static inline void corduit_transparent_open_flow(NEAppProxyFlow *flow, void (^completion)(NSError * _Nullable)) {
    [flow openWithLocalEndpoint:nil completionHandler:completion];
}

static inline void corduit_transparent_read_datagrams(
    NEAppProxyUDPFlow *flow,
    void (^completion)(NSArray<NSData *> * _Nullable, NSArray<NWEndpoint *> * _Nullable, NSError * _Nullable)) {
    [flow readDatagramsWithCompletionHandler:completion];
}

static inline void corduit_transparent_write_datagram(NEAppProxyUDPFlow *flow, NSData *data,
                                                     NSString *host, NSString *port,
                                                     void (^completion)(NSError * _Nullable)) {
    NWHostEndpoint *peer = [NWHostEndpoint endpointWithHostname:host port:port];
    [flow writeDatagrams:@[data] sentByEndpoints:@[peer] completionHandler:completion];
}

#pragma clang diagnostic pop
NS_ASSUME_NONNULL_END

#endif
