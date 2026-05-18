// SPDX-License-Identifier: Apache-2.0
/// @file   plugins/links/portmap/pcp.cpp
/// @brief  PCP RFC 6887 MAP opcode wire encoder/decoder.

#include "pcp.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <string>

namespace gn::link::portmap::pcp {

namespace {

constexpr std::uint8_t kIanaProtoTcp = 6;
constexpr std::uint8_t kIanaProtoUdp = 17;

constexpr std::uint8_t iana_protocol(gn_portmap_protocol_t p) noexcept {
    return p == GN_PORTMAP_TCP ? kIanaProtoTcp : kIanaProtoUdp;
}

void put_u16_be(std::uint8_t* dst, std::uint16_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>((v >> 8) & 0xff);
    dst[1] = static_cast<std::uint8_t>(v & 0xff);
}

void put_u32_be(std::uint8_t* dst, std::uint32_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>((v >> 24) & 0xff);
    dst[1] = static_cast<std::uint8_t>((v >> 16) & 0xff);
    dst[2] = static_cast<std::uint8_t>((v >> 8)  & 0xff);
    dst[3] = static_cast<std::uint8_t>( v        & 0xff);
}

std::uint16_t get_u16_be(const std::uint8_t* src) noexcept {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(src[0]) << 8) |
         static_cast<std::uint16_t>(src[1]));
}

std::uint32_t get_u32_be(const std::uint8_t* src) noexcept {
    return (static_cast<std::uint32_t>(src[0]) << 24) |
           (static_cast<std::uint32_t>(src[1]) << 16) |
           (static_cast<std::uint32_t>(src[2]) <<  8) |
            static_cast<std::uint32_t>(src[3]);
}

bool is_ipv4_mapped(const std::array<std::uint8_t, 16>& ip) noexcept {
    for (std::size_t i = 0; i < 10; ++i) {
        if (ip[i] != 0) return false;
    }
    return ip[10] == 0xff && ip[11] == 0xff;
}

}  // namespace

std::array<std::uint8_t, kMapRequestSize> encode_map_request(
    const MapRequest& req) noexcept {
    std::array<std::uint8_t, kMapRequestSize> out{};

    // Common header — RFC 6887 §7.1.
    out[0] = kVersion;
    out[1] = kOpMap | kRequestRMask;
    // out[2..3] reserved.
    put_u32_be(out.data() + 4, req.lifetime_s);
    // Client IP — 16 bytes at offset 8.
    std::copy(req.client_ip_v6.begin(), req.client_ip_v6.end(),
              out.begin() + 8);

    // MAP opcode body — RFC 6887 §11.1.
    std::uint8_t* body = out.data() + kRequestHeader;
    std::copy(req.nonce.begin(), req.nonce.end(), body + 0);  // nonce (12)
    body[12] = iana_protocol(req.protocol);                   // protocol
    body[13] = 0; body[14] = 0; body[15] = 0;                 // reserved
    put_u16_be(body + 16, req.int_port);                      // internal port
    put_u16_be(body + 18, req.ext_port_hint);                 // suggested ext port
    // Suggested external IP — 16 bytes, zero means "let the router pick".
    std::fill(body + 20, body + 36, std::uint8_t{0});
    return out;
}

std::optional<MapResponse> decode_map_response(const std::uint8_t* buf,
                                                std::size_t size) noexcept {
    if (!buf || size < kRequestHeader + kMapOpcodeBody) {
        return std::nullopt;
    }
    if (buf[0] != kVersion) {
        return std::nullopt;
    }
    if ((buf[1] & 0x80) == 0) {
        return std::nullopt;  // request bit, not a response
    }
    if ((buf[1] & 0x7f) != kOpMap) {
        return std::nullopt;
    }

    MapResponse r{};
    r.is_map      = true;
    r.result_code = buf[3];
    r.lifetime_s  = get_u32_be(buf + 4);
    r.epoch_s     = get_u32_be(buf + 8);

    const std::uint8_t* body = buf + kRequestHeader;
    // body[0..11] nonce — kept on the request side.
    const std::uint8_t proto_byte = body[12];
    r.protocol = (proto_byte == kIanaProtoTcp) ? GN_PORTMAP_TCP
                                                : GN_PORTMAP_UDP;
    r.int_port = get_u16_be(body + 16);
    r.ext_port = get_u16_be(body + 18);
    std::copy(body + 20, body + 36, r.ext_ip_v6.begin());
    return r;
}

std::string format_ip(const std::array<std::uint8_t, 16>& ip) noexcept {
    if (is_ipv4_mapped(ip)) {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                      ip[12], ip[13], ip[14], ip[15]);
        return std::string(buf);
    }
    // Plain colon-hex IPv6; not full RFC 5952 compression but good
    // enough for log lines and the public ext_ip field which carriers
    // pass through to the caller without further inspection.
    char buf[64];
    std::snprintf(buf, sizeof(buf),
                  "%02x%02x:%02x%02x:%02x%02x:%02x%02x:"
                  "%02x%02x:%02x%02x:%02x%02x:%02x%02x",
                  ip[0], ip[1], ip[2], ip[3], ip[4], ip[5], ip[6], ip[7],
                  ip[8], ip[9], ip[10], ip[11], ip[12], ip[13], ip[14], ip[15]);
    return std::string(buf);
}

std::array<std::uint8_t, 16> ipv4_mapped(const std::string& ipv4) noexcept {
    std::array<std::uint8_t, 16> out{};
    out[10] = 0xff;
    out[11] = 0xff;
    unsigned a = 0, b = 0, c = 0, d = 0;
    if (std::sscanf(ipv4.c_str(), "%u.%u.%u.%u", &a, &b, &c, &d) != 4) {
        return out;
    }
    if (a > 255 || b > 255 || c > 255 || d > 255) {
        return out;
    }
    out[12] = static_cast<std::uint8_t>(a);
    out[13] = static_cast<std::uint8_t>(b);
    out[14] = static_cast<std::uint8_t>(c);
    out[15] = static_cast<std::uint8_t>(d);
    return out;
}

}  // namespace gn::link::portmap::pcp
