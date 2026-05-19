// SPDX-License-Identifier: Apache-2.0
/// @file   plugins/links/portmap/portmap.hpp
/// @brief  Explicit NAT port-mapping plugin core.
///
/// Probes the local router for NAT-PMP (RFC 6886), PCP (RFC 6887) and
/// UPnP IGD support; exposes a small request/release/supported API
/// other plugins (ICE in particular) consume through the
/// `gn.link.portmap` extension.

#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include <sdk/extensions/portmap.h>
#include <sdk/host_api.h>
#include <sdk/types.h>

#include "upnp_igd.hpp"

namespace gn::link::portmap {

/// Hard upper bound on the wire size of any NAT-PMP / PCP message we
/// send or accept. PCP responses can grow with options; we only use
/// the MAP opcode and never read past the announced opcode body.
inline constexpr std::size_t kMaxPacketBytes = 1100;

/// Default port the router listens on for NAT-PMP and PCP.
inline constexpr std::uint16_t kPortmapServerPort = 5351;

/// Default lifetime when the operator does not pin one. Matches the
/// RFC 6886 SHOULD recommendation.
inline constexpr std::uint32_t kDefaultLifetimeSeconds = 7200;

struct GatewayInfo {
    /// Dotted-decimal IPv4 of the default gateway. Empty when the
    /// host has no default route or `/proc/net/route` could not be
    /// read.
    std::string ipv4;
};

/// Resolve the default IPv4 gateway from `/proc/net/route` on Linux,
/// or from `route get default` parsing on POSIX fallbacks. Returns an
/// empty `ipv4` when no default route is configured.
[[nodiscard]] GatewayInfo discover_default_gateway() noexcept;

/// NAT-PMP wire encoder/decoder helpers exposed for unit tests.
namespace nat_pmp {

inline constexpr std::uint8_t kVersion       = 0;
inline constexpr std::uint8_t kOpExternalReq = 0;
inline constexpr std::uint8_t kOpMapUdp      = 1;
inline constexpr std::uint8_t kOpMapTcp      = 2;
inline constexpr std::uint8_t kOpReplyMask   = 0x80;

/// 12-byte external-address request.
[[nodiscard]] std::array<std::uint8_t, 12> encode_external_request() noexcept;

struct MapRequest {
    gn_portmap_protocol_t protocol;
    std::uint16_t         int_port;
    std::uint16_t         ext_port_hint;
    std::uint32_t         lifetime_s;
};

/// 12-byte MAP request.
[[nodiscard]] std::array<std::uint8_t, 12> encode_map_request(
    const MapRequest& req) noexcept;

struct MapResponse {
    std::uint16_t result_code = 0;
    std::uint32_t epoch_s     = 0;
    std::uint16_t int_port    = 0;
    std::uint16_t ext_port    = 0;
    std::uint32_t lifetime_s  = 0;
    bool          is_map      = false;
    gn_portmap_protocol_t protocol = GN_PORTMAP_UDP;
};

/// Parse a 16-byte MAP response. Returns nullopt on truncation,
/// version mismatch, or opcode that is not a MAP reply.
[[nodiscard]] std::optional<MapResponse> decode_map_response(
    const std::uint8_t* buf, std::size_t size) noexcept;

}  // namespace nat_pmp

/// PCP wire encoder helpers exposed for unit tests.
namespace pcp {

inline constexpr std::uint8_t kVersion        = 2;
inline constexpr std::uint8_t kOpMap          = 1;
inline constexpr std::uint8_t kOpAnnounce     = 0;
inline constexpr std::uint8_t kRequestRMask   = 0x00;
inline constexpr std::uint8_t kResponseRMask  = 0x80;
inline constexpr std::size_t  kRequestHeader  = 24;
inline constexpr std::size_t  kMapOpcodeBody  = 36;
inline constexpr std::size_t  kMapRequestSize = kRequestHeader + kMapOpcodeBody;

struct MapRequest {
    gn_portmap_protocol_t protocol;
    std::uint16_t         int_port;
    std::uint16_t         ext_port_hint;
    std::uint32_t         lifetime_s;
    /// 16-byte client IP in PCP form: an IPv4-mapped IPv6 address
    /// (`::ffff:a.b.c.d`) per RFC 6887 §5.
    std::array<std::uint8_t, 16> client_ip_v6;
    /// 12-byte nonce that ties the response back to this request.
    std::array<std::uint8_t, 12> nonce;
};

/// Encode a MAP opcode request including the 24-byte common header
/// and the 36-byte MAP-opcode body.
[[nodiscard]] std::array<std::uint8_t, kMapRequestSize> encode_map_request(
    const MapRequest& req) noexcept;

struct MapResponse {
    std::uint8_t  result_code   = 0;
    std::uint32_t lifetime_s    = 0;
    std::uint32_t epoch_s       = 0;
    std::uint16_t int_port      = 0;
    std::uint16_t ext_port      = 0;
    std::array<std::uint8_t, 16> ext_ip_v6{};
    bool          is_map        = false;
    gn_portmap_protocol_t protocol = GN_PORTMAP_UDP;
};

/// Parse a MAP response. Returns nullopt on truncation, version
/// mismatch or wrong opcode tag.
[[nodiscard]] std::optional<MapResponse> decode_map_response(
    const std::uint8_t* buf, std::size_t size) noexcept;

/// Render a 16-byte address into its textual form (RFC 5952 for IPv6;
/// dotted-decimal when the value is an IPv4-mapped IPv6).
[[nodiscard]] std::string format_ip(
    const std::array<std::uint8_t, 16>& ip) noexcept;

/// Embed a dotted-decimal IPv4 into an IPv4-mapped IPv6.
[[nodiscard]] std::array<std::uint8_t, 16> ipv4_mapped(
    const std::string& ipv4) noexcept;

}  // namespace pcp

class PortMap {
public:
    PortMap();
    ~PortMap();

    PortMap(const PortMap&)            = delete;
    PortMap& operator=(const PortMap&) = delete;

    void set_host_api(const host_api_t* api) noexcept { api_ = api; }

    /// Bitmask of `GN_PORTMAP_PROTO_*`. Caches the result; failing
    /// `request()` clears the cache so the next call re-probes.
    [[nodiscard]] std::uint32_t supported_protocols() noexcept;

    /// Synchronous mapping request. Tries PCP first (richer error
    /// reporting), then NAT-PMP, then UPnP. Returns 0 on success
    /// and -1 on every-protocol-failed.
    [[nodiscard]] int request(gn_portmap_protocol_t protocol,
                              std::uint16_t int_port,
                              std::uint16_t ext_port_hint,
                              std::uint32_t lifetime_s_hint,
                              gn_portmap_mapping_t* out) noexcept;

    /// Release a mapping. Best-effort: removes the entry from the
    /// renewal table even when the router declines.
    [[nodiscard]] int release(gn_portmap_protocol_t protocol,
                              std::uint16_t int_port) noexcept;

    /// Stop the renewal thread and drop every cached mapping. Called
    /// on plugin unregister; idempotent.
    void shutdown() noexcept;

    /// Test-only override for the gateway resolver. Empty string
    /// disables the override.
    void set_gateway_override(std::string ipv4) noexcept;

    /// Test-only knob: force the supported_protocols cache to a
    /// fixed value without probing the network. Pass `~0u` to clear
    /// the override.
    void set_supported_protocols_override(std::uint32_t mask) noexcept;

private:
    struct Mapping {
        gn_portmap_protocol_t protocol     = GN_PORTMAP_UDP;
        std::uint16_t         int_port     = 0;
        std::uint16_t         ext_port     = 0;
        std::uint32_t         lifetime_s   = 0;
        std::chrono::steady_clock::time_point granted_at{};
        std::string           ext_ip;
        /// Which protocol the mapping was negotiated with — guides
        /// renewal. `0` means "unknown / dummy".
        std::uint32_t         protocol_bit = 0;
    };

    /// Send a UDP packet to `gateway_ip:port` and read the first
    /// response that arrives within `timeout`. Returns the response
    /// size or 0 on timeout / socket error.
    std::size_t udp_round_trip(const std::string& gateway_ip,
                               std::uint16_t port,
                               const std::uint8_t* tx, std::size_t tx_size,
                               std::uint8_t* rx, std::size_t rx_capacity,
                               std::chrono::milliseconds timeout) noexcept;

    [[nodiscard]] std::uint32_t probe_protocols(
        const std::string& gateway_ip) noexcept;

    [[nodiscard]] int try_nat_pmp(const std::string& gateway_ip,
                                   gn_portmap_protocol_t protocol,
                                   std::uint16_t int_port,
                                   std::uint16_t ext_port_hint,
                                   std::uint32_t lifetime_s,
                                   gn_portmap_mapping_t* out) noexcept;

    [[nodiscard]] int try_pcp(const std::string& gateway_ip,
                               gn_portmap_protocol_t protocol,
                               std::uint16_t int_port,
                               std::uint16_t ext_port_hint,
                               std::uint32_t lifetime_s,
                               gn_portmap_mapping_t* out) noexcept;

    [[nodiscard]] int try_upnp(const std::string& gateway_ip,
                                gn_portmap_protocol_t protocol,
                                std::uint16_t int_port,
                                std::uint16_t ext_port_hint,
                                std::uint32_t lifetime_s,
                                gn_portmap_mapping_t* out) noexcept;

    void start_renewal_thread();
    void renewal_loop();

    [[nodiscard]] std::string effective_gateway() noexcept;

    const host_api_t*                       api_ = nullptr;

    mutable std::mutex                      state_mu_;
    std::optional<std::uint32_t>            supported_cache_;
    std::unordered_map<std::uint32_t, Mapping> mappings_;
    std::string                              gateway_override_;
    std::optional<std::uint32_t>             supported_override_;
    /// Cached UPnP IGD descriptor — populated when SSDP discovery
    /// succeeds during `probe_protocols`. Reused across requests so we
    /// pay the SSDP+HTTP-GET cost once per cache lifetime.
    std::optional<upnp_igd::ServiceDescriptor> upnp_service_;

    std::atomic<bool>                       shutdown_{false};
    std::thread                             renewal_thread_;
    std::condition_variable                 renewal_cv_;
    std::mutex                              renewal_mu_;
};

}  // namespace gn::link::portmap
