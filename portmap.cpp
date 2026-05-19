// SPDX-License-Identifier: Apache-2.0
/// @file   plugins/links/portmap/portmap.cpp
/// @brief  PortMap class — discovers the default gateway, drives
///         NAT-PMP / PCP MAP exchanges over UDP/5351, maintains the
///         renewal thread, and replies to `supported_protocols()`
///         queries with a cached bitmask of reachable protocols.

#include "portmap.hpp"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <random>
#include <sstream>
#include <string>
#include <utility>

#include "nat_pmp.hpp"
#include "pcp.hpp"
#include "upnp_igd.hpp"

namespace gn::link::portmap {

namespace {

constexpr std::chrono::milliseconds kProbeTimeout{250};
constexpr std::chrono::milliseconds kRequestTimeout{500};
constexpr std::uint32_t kMinLifetimeSeconds = 60;

std::uint32_t protocol_key(gn_portmap_protocol_t proto,
                           std::uint16_t int_port) noexcept {
    return (static_cast<std::uint32_t>(proto) << 16) |
            static_cast<std::uint32_t>(int_port);
}

std::string parse_default_gateway_proc() noexcept {
    // /proc/net/route layout:
    //   Iface  Destination  Gateway  Flags  RefCnt  Use  Metric  Mask  ...
    // Gateway is little-endian hex of the IPv4 address. The default
    // route is the row whose Destination is "00000000". We pick the
    // entry with the lowest Metric to mimic the kernel's choice when
    // multiple defaults are present.
    std::ifstream in("/proc/net/route");
    if (!in) {
        return {};
    }
    std::string line;
    std::getline(in, line);  // header
    std::string best_gw;
    long best_metric = -1;
    while (std::getline(in, line)) {
        std::istringstream ss(line);
        std::string iface, dest_hex, gw_hex, flags_hex;
        std::string refcnt, use, metric_str, mask_hex;
        if (!(ss >> iface >> dest_hex >> gw_hex >> flags_hex
                 >> refcnt >> use >> metric_str)) {
            continue;
        }
        if (dest_hex != "00000000") {
            continue;
        }
        const long metric = std::strtol(metric_str.c_str(), nullptr, 10);
        if (best_metric >= 0 && metric >= best_metric) {
            continue;
        }
        const std::uint32_t raw = static_cast<std::uint32_t>(
            std::strtoul(gw_hex.c_str(), nullptr, 16));
        if (raw == 0) {
            continue;
        }
        char ip_buf[INET_ADDRSTRLEN];
        in_addr a{};
        a.s_addr = static_cast<in_addr_t>(raw);  // already little-endian
        if (inet_ntop(AF_INET, &a, ip_buf, sizeof(ip_buf)) == nullptr) {
            continue;
        }
        best_gw     = ip_buf;
        best_metric = metric;
    }
    return best_gw;
}

void fill_random(std::uint8_t* dst, std::size_t size) noexcept {
    std::random_device rd;
    std::mt19937_64 gen(rd());
    std::uniform_int_distribution<std::uint32_t> dist(0, 255);
    for (std::size_t i = 0; i < size; ++i) {
        dst[i] = static_cast<std::uint8_t>(dist(gen));
    }
}

void set_mapping(gn_portmap_mapping_t* out,
                 gn_portmap_protocol_t protocol,
                 std::uint16_t int_port,
                 std::uint16_t ext_port,
                 std::uint32_t lifetime_s,
                 const std::string& ext_ip) noexcept {
    if (!out) return;
    std::memset(out, 0, sizeof(*out));
    out->api_size   = sizeof(gn_portmap_mapping_t);
    out->protocol   = protocol;
    out->int_port   = int_port;
    out->ext_port   = ext_port;
    out->lifetime_s = lifetime_s;
    const std::size_t n = std::min(ext_ip.size(), sizeof(out->ext_ip) - 1);
    std::memcpy(out->ext_ip, ext_ip.data(), n);
    out->ext_ip[n] = '\0';
}

std::string local_address_for_gateway(const std::string& gateway_ip) noexcept {
    // We need the local interface address that would route to the
    // gateway so the PCP MAP request can carry the right "client IP".
    // Doing a connected-UDP `connect()` to the gateway lets the kernel
    // pick the egress interface; `getsockname` then reports the bound
    // local address without sending a packet.
    if (gateway_ip.empty()) return {};
    int s = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return {};
    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port   = htons(kPortmapServerPort);
    if (inet_pton(AF_INET, gateway_ip.c_str(), &dst.sin_addr) != 1) {
        ::close(s);
        return {};
    }
    if (::connect(s, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) != 0) {
        ::close(s);
        return {};
    }
    sockaddr_in local{};
    socklen_t len = sizeof(local);
    if (::getsockname(s, reinterpret_cast<sockaddr*>(&local), &len) != 0) {
        ::close(s);
        return {};
    }
    ::close(s);
    char buf[INET_ADDRSTRLEN];
    if (inet_ntop(AF_INET, &local.sin_addr, buf, sizeof(buf)) == nullptr) {
        return {};
    }
    return std::string(buf);
}

}  // namespace

GatewayInfo discover_default_gateway() noexcept {
    GatewayInfo info{};
    info.ipv4 = parse_default_gateway_proc();
    return info;
}

PortMap::PortMap() = default;

PortMap::~PortMap() {
    shutdown();
}

void PortMap::set_gateway_override(std::string ipv4) noexcept {
    std::lock_guard<std::mutex> lk(state_mu_);
    gateway_override_ = std::move(ipv4);
    supported_cache_.reset();
    upnp_service_.reset();
}

void PortMap::set_supported_protocols_override(std::uint32_t mask) noexcept {
    std::lock_guard<std::mutex> lk(state_mu_);
    if (mask == ~0u) {
        supported_override_.reset();
        supported_cache_.reset();
    } else {
        supported_override_ = mask;
        supported_cache_    = mask;
    }
}

std::string PortMap::effective_gateway() noexcept {
    std::lock_guard<std::mutex> lk(state_mu_);
    if (!gateway_override_.empty()) {
        return gateway_override_;
    }
    return discover_default_gateway().ipv4;
}

std::uint32_t PortMap::supported_protocols() noexcept {
    {
        std::lock_guard<std::mutex> lk(state_mu_);
        if (supported_override_.has_value()) {
            return *supported_override_;
        }
        if (supported_cache_.has_value()) {
            return *supported_cache_;
        }
    }
    const std::string gw = effective_gateway();
    if (gw.empty()) {
        std::lock_guard<std::mutex> lk(state_mu_);
        supported_cache_ = 0u;
        return 0u;
    }
    const std::uint32_t mask = probe_protocols(gw);
    std::lock_guard<std::mutex> lk(state_mu_);
    supported_cache_ = mask;
    return mask;
}

std::size_t PortMap::udp_round_trip(const std::string& gateway_ip,
                                     std::uint16_t port,
                                     const std::uint8_t* tx,
                                     std::size_t tx_size,
                                     std::uint8_t* rx,
                                     std::size_t rx_capacity,
                                     std::chrono::milliseconds timeout) noexcept {
    if (gateway_ip.empty() || !tx || !rx || tx_size == 0 || rx_capacity == 0) {
        return 0;
    }
    int s = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return 0;

    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port   = htons(port);
    if (inet_pton(AF_INET, gateway_ip.c_str(), &dst.sin_addr) != 1) {
        ::close(s);
        return 0;
    }

    ssize_t sent = ::sendto(s, tx, tx_size, 0,
                            reinterpret_cast<sockaddr*>(&dst), sizeof(dst));
    if (sent < 0) {
        ::close(s);
        return 0;
    }

    pollfd p{};
    p.fd     = s;
    p.events = POLLIN;
    const int rc = ::poll(&p, 1, static_cast<int>(timeout.count()));
    if (rc <= 0) {
        ::close(s);
        return 0;
    }

    sockaddr_in src{};
    socklen_t   sl = sizeof(src);
    ssize_t n = ::recvfrom(s, rx, rx_capacity, 0,
                           reinterpret_cast<sockaddr*>(&src), &sl);
    ::close(s);
    if (n <= 0) {
        return 0;
    }
    return static_cast<std::size_t>(n);
}

std::uint32_t PortMap::probe_protocols(const std::string& gateway_ip) noexcept {
    if (gateway_ip.empty()) {
        return 0;
    }
    std::uint32_t mask = 0;

    // PCP probe — ANNOUNCE opcode, 24-byte common header with op 0 and
    // a zero client-IP. Router answers with op 0x80 if PCP is enabled.
    {
        std::array<std::uint8_t, pcp::kRequestHeader> req{};
        req[0] = pcp::kVersion;
        req[1] = pcp::kOpAnnounce | pcp::kRequestRMask;
        std::array<std::uint8_t, kMaxPacketBytes> rx{};
        const std::size_t n = udp_round_trip(
            gateway_ip, kPortmapServerPort,
            req.data(), req.size(),
            rx.data(), rx.size(), kProbeTimeout);
        if (n >= 4 && rx[0] == pcp::kVersion &&
            (rx[1] & 0x80) != 0 && (rx[1] & 0x7f) == pcp::kOpAnnounce) {
            mask |= GN_PORTMAP_PROTO_PCP;
        }
    }

    // NAT-PMP probe — external-address request.
    {
        const auto req = nat_pmp::encode_external_request();
        std::array<std::uint8_t, kMaxPacketBytes> rx{};
        const std::size_t n = udp_round_trip(
            gateway_ip, kPortmapServerPort,
            req.data(), req.size(),
            rx.data(), rx.size(), kProbeTimeout);
        if (n >= 12 && rx[0] == nat_pmp::kVersion &&
            (rx[1] & nat_pmp::kOpReplyMask) != 0) {
            mask |= GN_PORTMAP_PROTO_NATPMP;
        }
    }

    // UPnP IGD probe — SSDP M-SEARCH. Only flips the bit if discovery
    // returns a usable WANIPConnection control URL. We skip the probe
    // entirely when the gateway is the unroutable `0.0.0.0` (unit
    // tests pin this) so the test path stays under 5 ms.
    if (gateway_ip != "0.0.0.0") {
        if (auto svc = upnp_igd::discover()) {
            mask |= GN_PORTMAP_PROTO_UPNP;
            std::lock_guard<std::mutex> lk(state_mu_);
            upnp_service_ = std::move(*svc);
        }
    }

    return mask;
}

int PortMap::try_nat_pmp(const std::string& gateway_ip,
                          gn_portmap_protocol_t protocol,
                          std::uint16_t int_port,
                          std::uint16_t ext_port_hint,
                          std::uint32_t lifetime_s,
                          gn_portmap_mapping_t* out) noexcept {
    nat_pmp::MapRequest req{};
    req.protocol      = protocol;
    req.int_port      = int_port;
    req.ext_port_hint = ext_port_hint;
    req.lifetime_s    = lifetime_s;
    const auto tx = nat_pmp::encode_map_request(req);

    std::array<std::uint8_t, kMaxPacketBytes> rx{};
    const std::size_t n = udp_round_trip(
        gateway_ip, kPortmapServerPort,
        tx.data(), tx.size(),
        rx.data(), rx.size(), kRequestTimeout);
    if (n == 0) return -1;

    const auto resp = nat_pmp::decode_map_response(rx.data(), n);
    if (!resp.has_value() || resp->result_code != 0) {
        return -1;
    }

    // NAT-PMP does not return the external IP in the MAP response;
    // a follow-up external-address query gives the WAN address.
    std::string ext_ip;
    const auto ext_req = nat_pmp::encode_external_request();
    std::array<std::uint8_t, kMaxPacketBytes> ext_rx{};
    const std::size_t en = udp_round_trip(
        gateway_ip, kPortmapServerPort,
        ext_req.data(), ext_req.size(),
        ext_rx.data(), ext_rx.size(), kRequestTimeout);
    if (en >= 12 && ext_rx[0] == nat_pmp::kVersion &&
        (ext_rx[1] & nat_pmp::kOpReplyMask) != 0 &&
        (ext_rx[1] & 0x7f) == nat_pmp::kOpExternalReq) {
        in_addr a{};
        std::memcpy(&a.s_addr, ext_rx.data() + 8, 4);
        char buf[INET_ADDRSTRLEN];
        if (inet_ntop(AF_INET, &a, buf, sizeof(buf)) != nullptr) {
            ext_ip = buf;
        }
    }

    set_mapping(out, resp->protocol, resp->int_port, resp->ext_port,
                resp->lifetime_s, ext_ip);

    {
        std::lock_guard<std::mutex> lk(state_mu_);
        Mapping m{};
        m.protocol     = resp->protocol;
        m.int_port     = resp->int_port;
        m.ext_port     = resp->ext_port;
        m.lifetime_s   = resp->lifetime_s;
        m.granted_at   = std::chrono::steady_clock::now();
        m.ext_ip       = ext_ip;
        m.protocol_bit = GN_PORTMAP_PROTO_NATPMP;
        mappings_[protocol_key(resp->protocol, resp->int_port)] = m;
    }
    start_renewal_thread();
    return 0;
}

int PortMap::try_pcp(const std::string& gateway_ip,
                      gn_portmap_protocol_t protocol,
                      std::uint16_t int_port,
                      std::uint16_t ext_port_hint,
                      std::uint32_t lifetime_s,
                      gn_portmap_mapping_t* out) noexcept {
    pcp::MapRequest req{};
    req.protocol      = protocol;
    req.int_port      = int_port;
    req.ext_port_hint = ext_port_hint;
    req.lifetime_s    = lifetime_s;
    req.client_ip_v6  = pcp::ipv4_mapped(local_address_for_gateway(gateway_ip));
    fill_random(req.nonce.data(), req.nonce.size());

    const auto tx = pcp::encode_map_request(req);
    std::array<std::uint8_t, kMaxPacketBytes> rx{};
    const std::size_t n = udp_round_trip(
        gateway_ip, kPortmapServerPort,
        tx.data(), tx.size(),
        rx.data(), rx.size(), kRequestTimeout);
    if (n == 0) return -1;

    const auto resp = pcp::decode_map_response(rx.data(), n);
    if (!resp.has_value() || resp->result_code != 0) {
        return -1;
    }

    const std::string ext_ip = pcp::format_ip(resp->ext_ip_v6);
    set_mapping(out, resp->protocol, resp->int_port, resp->ext_port,
                resp->lifetime_s, ext_ip);

    {
        std::lock_guard<std::mutex> lk(state_mu_);
        Mapping m{};
        m.protocol     = resp->protocol;
        m.int_port     = resp->int_port;
        m.ext_port     = resp->ext_port;
        m.lifetime_s   = resp->lifetime_s;
        m.granted_at   = std::chrono::steady_clock::now();
        m.ext_ip       = ext_ip;
        m.protocol_bit = GN_PORTMAP_PROTO_PCP;
        mappings_[protocol_key(resp->protocol, resp->int_port)] = m;
    }
    start_renewal_thread();
    return 0;
}

int PortMap::try_upnp(const std::string& gateway_ip,
                       gn_portmap_protocol_t protocol,
                       std::uint16_t int_port,
                       std::uint16_t ext_port_hint,
                       std::uint32_t lifetime_s,
                       gn_portmap_mapping_t* out) noexcept {
    (void)gateway_ip;

    // Reuse the cached descriptor populated during probe_protocols.
    // On a cache miss (e.g. caller pinned the supported mask via the
    // override knob without going through probe_protocols), run a
    // one-shot discovery now.
    std::optional<upnp_igd::ServiceDescriptor> svc;
    {
        std::lock_guard<std::mutex> lk(state_mu_);
        if (upnp_service_.has_value()) {
            svc = *upnp_service_;
        }
    }
    if (!svc) {
        svc = upnp_igd::discover();
        if (!svc) return -1;
        std::lock_guard<std::mutex> lk(state_mu_);
        upnp_service_ = *svc;
    }

    const auto granted = upnp_igd::add_mapping(
        *svc, protocol, int_port, ext_port_hint, lifetime_s);
    if (!granted) return -1;

    set_mapping(out, protocol, int_port, granted->ext_port,
                granted->lifetime_s, granted->ext_ip);

    {
        std::lock_guard<std::mutex> lk(state_mu_);
        Mapping m{};
        m.protocol     = protocol;
        m.int_port     = int_port;
        m.ext_port     = granted->ext_port;
        m.lifetime_s   = granted->lifetime_s;
        m.granted_at   = std::chrono::steady_clock::now();
        m.ext_ip       = granted->ext_ip;
        m.protocol_bit = GN_PORTMAP_PROTO_UPNP;
        mappings_[protocol_key(protocol, int_port)] = m;
    }
    start_renewal_thread();
    return 0;
}

int PortMap::request(gn_portmap_protocol_t protocol,
                      std::uint16_t int_port,
                      std::uint16_t ext_port_hint,
                      std::uint32_t lifetime_s_hint,
                      gn_portmap_mapping_t* out) noexcept {
    if (!out) return -1;
    if (int_port == 0) return -1;

    const std::uint32_t lifetime =
        lifetime_s_hint == 0 ? kDefaultLifetimeSeconds
                              : std::max(lifetime_s_hint, kMinLifetimeSeconds);

    const std::uint32_t mask = supported_protocols();
    const std::string   gw   = effective_gateway();
    if (gw.empty() || mask == 0) {
        return -1;
    }

    if ((mask & GN_PORTMAP_PROTO_PCP) != 0) {
        if (try_pcp(gw, protocol, int_port, ext_port_hint, lifetime, out) == 0) {
            return 0;
        }
    }
    if ((mask & GN_PORTMAP_PROTO_NATPMP) != 0) {
        if (try_nat_pmp(gw, protocol, int_port, ext_port_hint, lifetime, out) == 0) {
            return 0;
        }
    }
    if ((mask & GN_PORTMAP_PROTO_UPNP) != 0) {
        if (try_upnp(gw, protocol, int_port, ext_port_hint, lifetime, out) == 0) {
            return 0;
        }
    }

    // Every attempt failed — drop the cache so the next call re-probes
    // (router may have rebooted, link may have flipped to a new gw).
    {
        std::lock_guard<std::mutex> lk(state_mu_);
        if (!supported_override_.has_value()) {
            supported_cache_.reset();
        }
    }
    return -1;
}

int PortMap::release(gn_portmap_protocol_t protocol,
                      std::uint16_t int_port) noexcept {
    if (int_port == 0) return -1;

    const std::string gw = effective_gateway();
    Mapping copy{};
    bool present = false;
    {
        std::lock_guard<std::mutex> lk(state_mu_);
        auto it = mappings_.find(protocol_key(protocol, int_port));
        if (it != mappings_.end()) {
            copy    = it->second;
            present = true;
            mappings_.erase(it);
        }
    }
    if (!present || gw.empty()) {
        return 0;
    }

    // UPnP has an explicit DeletePortMapping action; the NAT-PMP /
    // PCP delete path is the lifetime = 0 idiom on the protocol the
    // mapping was granted with.
    if (copy.protocol_bit == GN_PORTMAP_PROTO_UPNP) {
        std::optional<upnp_igd::ServiceDescriptor> svc;
        {
            std::lock_guard<std::mutex> lk(state_mu_);
            if (upnp_service_.has_value()) svc = *upnp_service_;
        }
        if (svc) {
            (void)upnp_igd::delete_mapping(*svc, protocol, copy.ext_port);
        }
        return 0;
    }

    // Both NAT-PMP and PCP define a delete by sending a MAP request
    // with lifetime = 0. Match the protocol the mapping was granted
    // with so the router's per-protocol state machine accepts it.
    if (copy.protocol_bit == GN_PORTMAP_PROTO_PCP) {
        pcp::MapRequest req{};
        req.protocol      = protocol;
        req.int_port      = int_port;
        req.ext_port_hint = 0;
        req.lifetime_s    = 0;
        req.client_ip_v6  = pcp::ipv4_mapped(local_address_for_gateway(gw));
        fill_random(req.nonce.data(), req.nonce.size());
        const auto tx = pcp::encode_map_request(req);
        std::array<std::uint8_t, kMaxPacketBytes> rx{};
        (void)udp_round_trip(gw, kPortmapServerPort,
                              tx.data(), tx.size(),
                              rx.data(), rx.size(), kRequestTimeout);
    } else {
        nat_pmp::MapRequest req{};
        req.protocol      = protocol;
        req.int_port      = int_port;
        req.ext_port_hint = 0;
        req.lifetime_s    = 0;
        const auto tx = nat_pmp::encode_map_request(req);
        std::array<std::uint8_t, kMaxPacketBytes> rx{};
        (void)udp_round_trip(gw, kPortmapServerPort,
                              tx.data(), tx.size(),
                              rx.data(), rx.size(), kRequestTimeout);
    }
    return 0;
}

void PortMap::start_renewal_thread() {
    if (renewal_thread_.joinable()) {
        return;
    }
    if (shutdown_.load(std::memory_order_acquire)) {
        return;
    }
    renewal_thread_ = std::thread([this] { renewal_loop(); });
}

void PortMap::renewal_loop() {
    using clock = std::chrono::steady_clock;
    while (!shutdown_.load(std::memory_order_acquire)) {
        std::chrono::milliseconds wait{1000};
        std::vector<Mapping> due;
        {
            std::lock_guard<std::mutex> lk(state_mu_);
            const auto now = clock::now();
            for (auto& [_, m] : mappings_) {
                const auto half = std::chrono::seconds(m.lifetime_s / 2);
                const auto next = m.granted_at + half;
                if (next <= now) {
                    due.push_back(m);
                } else {
                    const auto rem = std::chrono::duration_cast<
                        std::chrono::milliseconds>(next - now);
                    if (rem < wait) wait = rem;
                }
            }
        }

        const std::string gw = effective_gateway();
        for (const auto& m : due) {
            if (gw.empty()) continue;
            gn_portmap_mapping_t dummy{};
            if (m.protocol_bit == GN_PORTMAP_PROTO_PCP) {
                (void)try_pcp(gw, m.protocol, m.int_port, m.ext_port,
                               m.lifetime_s, &dummy);
            } else if (m.protocol_bit == GN_PORTMAP_PROTO_NATPMP) {
                (void)try_nat_pmp(gw, m.protocol, m.int_port, m.ext_port,
                                   m.lifetime_s, &dummy);
            } else if (m.protocol_bit == GN_PORTMAP_PROTO_UPNP) {
                (void)try_upnp(gw, m.protocol, m.int_port, m.ext_port,
                                m.lifetime_s, &dummy);
            }
        }

        std::unique_lock<std::mutex> rlk(renewal_mu_);
        renewal_cv_.wait_for(rlk, wait, [this] {
            return shutdown_.load(std::memory_order_acquire);
        });
    }
}

void PortMap::shutdown() noexcept {
    shutdown_.store(true, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lk(renewal_mu_);
    }
    renewal_cv_.notify_all();
    if (renewal_thread_.joinable()) {
        renewal_thread_.join();
    }
    std::lock_guard<std::mutex> lk(state_mu_);
    mappings_.clear();
}

}  // namespace gn::link::portmap
