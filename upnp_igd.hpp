// SPDX-License-Identifier: Apache-2.0
/// @file   plugins/links/portmap/upnp_igd.hpp
/// @brief  UPnP InternetGatewayDevice (IGD) client — SSDP discovery
///         plus SOAP control for WANIPConnection:1 (with :2 fallback).
///
/// Implements the third leg of the portmap protocol matrix alongside
/// NAT-PMP (`nat_pmp.cpp`) and PCP (`pcp.cpp`). The codec is pure
/// (no sockets); the network calls live in `discover()` /
/// `add_mapping()` / `delete_mapping()` / `get_external_ip()`.
///
/// We target IGD-D 1.0 (`WANIPConnection:1`) and silently accept
/// `WANIPConnection:2` routers because their AddPortMapping /
/// DeletePortMapping / GetExternalIPAddress actions are wire-compatible
/// for the parameters we send.

#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <sdk/extensions/portmap.h>

namespace gn::link::portmap::upnp_igd {

/// Multicast address SSDP listens on.
inline constexpr const char* kSsdpAddress = "239.255.255.250";

/// UDP port SSDP listens on (multicast for M-SEARCH, source port for
/// the unicast response).
inline constexpr std::uint16_t kSsdpPort = 1900;

/// MX value the M-SEARCH advertises. Routers MUST respond within this
/// many seconds (RFC: 1..5).
inline constexpr int kSsdpMxSeconds = 2;

/// Search-target the client uses. The device version covers both
/// IGD v1 and v2 routers in practice — v2 firmware also answers the
/// v1 ST so a single probe is enough.
inline constexpr const char* kSsdpSearchTarget =
    "urn:schemas-upnp-org:device:InternetGatewayDevice:1";

/// SOAP namespace for AddPortMapping / DeletePortMapping /
/// GetExternalIPAddress under WANIPConnection:1.
inline constexpr const char* kWanIpConnectionV1 =
    "urn:schemas-upnp-org:service:WANIPConnection:1";

/// WANIPConnection v2 — wire-compatible for the actions we use.
inline constexpr const char* kWanIpConnectionV2 =
    "urn:schemas-upnp-org:service:WANIPConnection:2";

/// Description of a reachable IGD service. `service_type` is the
/// `<serviceType>` element of the matched service; `control_url` is
/// the absolute HTTP URL the SOAP calls POST to.
struct ServiceDescriptor {
    std::string service_type;
    std::string control_url;
    /// IPv4 dotted-decimal of the LAN-side gateway interface as it
    /// answered the SSDP probe. Useful when the host has multiple
    /// default routes — the SSDP responder is by definition the right
    /// gateway for this LAN.
    std::string gateway_ipv4;
    /// IPv4 dotted-decimal of the local interface that received the
    /// unicast response. This is the address the router will accept
    /// in `<NewInternalClient>` (it has to be on the same subnet).
    std::string local_ipv4;
};

/// Build the exact byte payload of the M-SEARCH packet. Exposed so
/// unit tests can string-compare against the RFC text.
[[nodiscard]] std::string build_ssdp_msearch() noexcept;

/// Build the SOAP envelope for AddPortMapping. `service_type` must
/// match the matched service (`WANIPConnection:1` or `:2`). UDP/TCP
/// is rendered as the IANA-style uppercase string.
[[nodiscard]] std::string build_add_port_mapping_envelope(
    const std::string&    service_type,
    gn_portmap_protocol_t protocol,
    std::uint16_t         int_port,
    std::uint16_t         ext_port,
    const std::string&    internal_client_ipv4,
    std::uint32_t         lifetime_s,
    const std::string&    description) noexcept;

/// Build the SOAP envelope for DeletePortMapping.
[[nodiscard]] std::string build_delete_port_mapping_envelope(
    const std::string&    service_type,
    gn_portmap_protocol_t protocol,
    std::uint16_t         ext_port) noexcept;

/// Build the SOAP envelope for GetExternalIPAddress. The action takes
/// no arguments so the envelope is fixed apart from the service URN.
[[nodiscard]] std::string build_get_external_ip_envelope(
    const std::string& service_type) noexcept;

/// Extract the `LOCATION:` header value from a raw SSDP/HTTP response.
/// Returns an empty string when the header is absent. The match is
/// case-insensitive on the header name per RFC 2616 §4.2.
[[nodiscard]] std::string extract_ssdp_location(
    const std::string& response) noexcept;

/// Pull `<NewExternalIPAddress>` out of a GetExternalIPAddress SOAP
/// response. Returns empty when the tag is missing or empty.
[[nodiscard]] std::string extract_external_ip(
    const std::string& soap_body) noexcept;

/// Pull the SOAP fault `<errorCode>` (or UPnP-Action
/// `<UPnPError><errorCode>`) out of a 500 SOAP fault body. Returns
/// `std::nullopt` when no errorCode is present.
[[nodiscard]] std::optional<int> extract_soap_error_code(
    const std::string& soap_body) noexcept;

/// Pull the first matching service from a parsed device-description
/// XML. Walks every `<service>` block, returning the first whose
/// `<serviceType>` is `WANIPConnection:1`; on miss it falls back to
/// `WANIPConnection:2`. The returned `control_url` is resolved against
/// `base_url` so the result is always absolute.
[[nodiscard]] std::optional<ServiceDescriptor> extract_wan_ip_service(
    const std::string& description_xml,
    const std::string& base_url) noexcept;

/// Parse a URL of the form `http://host[:port]/path` into its parts.
/// Returns false on syntax errors. `port` defaults to 80 when omitted.
[[nodiscard]] bool parse_http_url(const std::string& url,
                                  std::string*       host,
                                  std::uint16_t*     port,
                                  std::string*       path) noexcept;

/// Resolve `ref` against `base`. When `ref` is absolute it is returned
/// unchanged; when it starts with `/` the host:port of `base` is
/// prepended; otherwise the path of `base` up to the last `/` is used
/// as the directory prefix.
[[nodiscard]] std::string resolve_url(const std::string& base,
                                       const std::string& ref) noexcept;

/// Result of a successful `add_mapping()`.
struct MappingResult {
    std::string   ext_ip;
    std::uint16_t ext_port   = 0;
    std::uint32_t lifetime_s = 0;
};

/// Network: send an M-SEARCH, collect responses for up to
/// `kSsdpMxSeconds + 1` seconds, fetch the first device description
/// that exposes a usable WAN IP service, and return the descriptor.
/// Returns nullopt on every failure path so the caller can fall back
/// to NAT-PMP/PCP without further inspection.
[[nodiscard]] std::optional<ServiceDescriptor> discover() noexcept;

/// Network: SOAP `AddPortMapping` on `svc`. Returns the granted
/// mapping (ext_ip + ext_port + lifetime) or nullopt on failure.
/// `lifetime_s` of 0 means "permanent"; some firmware caps it at
/// 604800 (one week) and writes back a clamped value via the
/// associated GetExternalIPAddress / GetSpecificPortMappingEntry call
/// — we report the requested lifetime as-is on success since the
/// AddPortMapping reply has no `<NewLeaseDuration>` field.
[[nodiscard]] std::optional<MappingResult> add_mapping(
    const ServiceDescriptor& svc,
    gn_portmap_protocol_t    protocol,
    std::uint16_t            int_port,
    std::uint16_t            ext_port_hint,
    std::uint32_t            lifetime_s) noexcept;

/// Network: SOAP `DeletePortMapping`. Best-effort; returns true on a
/// 200 OK, false otherwise. The caller should still drop the mapping
/// from its renewal table even on false.
bool delete_mapping(const ServiceDescriptor& svc,
                    gn_portmap_protocol_t    protocol,
                    std::uint16_t            ext_port) noexcept;

}  // namespace gn::link::portmap::upnp_igd
