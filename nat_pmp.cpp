// SPDX-License-Identifier: Apache-2.0
/// @file   plugins/links/portmap/nat_pmp.cpp
/// @brief  NAT-PMP RFC 6886 wire encoder/decoder.

#include "nat_pmp.hpp"

#include <cstring>

namespace gn::link::portmap::nat_pmp {

namespace {

constexpr std::uint8_t opcode_for(gn_portmap_protocol_t p) noexcept {
    return p == GN_PORTMAP_TCP ? kOpMapTcp : kOpMapUdp;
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

}  // namespace

std::array<std::uint8_t, 12> encode_external_request() noexcept {
    std::array<std::uint8_t, 12> out{};
    out[0] = kVersion;
    out[1] = kOpExternalReq;
    // Bytes 2..11 are reserved and MUST be zero. The 12-byte response
    // size matches but the request itself fits in 2 bytes — RFC 6886
    // §3.2 pads to 12 so the request size matches the response prefix.
    return out;
}

std::array<std::uint8_t, 12> encode_map_request(const MapRequest& req) noexcept {
    std::array<std::uint8_t, 12> out{};
    out[0] = kVersion;
    out[1] = opcode_for(req.protocol);
    // out[2..3] reserved.
    put_u16_be(out.data() + 4, req.int_port);
    put_u16_be(out.data() + 6, req.ext_port_hint);
    put_u32_be(out.data() + 8, req.lifetime_s);
    return out;
}

std::optional<MapResponse> decode_map_response(const std::uint8_t* buf,
                                                std::size_t size) noexcept {
    if (!buf || size < 16) {
        return std::nullopt;
    }
    if (buf[0] != kVersion) {
        return std::nullopt;
    }
    const std::uint8_t op = buf[1];
    if ((op & kOpReplyMask) == 0) {
        return std::nullopt;
    }
    const std::uint8_t raw_op = static_cast<std::uint8_t>(op & 0x7f);
    if (raw_op != kOpMapUdp && raw_op != kOpMapTcp) {
        return std::nullopt;
    }

    MapResponse r{};
    r.is_map      = true;
    r.protocol    = (raw_op == kOpMapTcp) ? GN_PORTMAP_TCP : GN_PORTMAP_UDP;
    r.result_code = get_u16_be(buf + 2);
    r.epoch_s     = get_u32_be(buf + 4);
    r.int_port    = get_u16_be(buf + 8);
    r.ext_port    = get_u16_be(buf + 10);
    r.lifetime_s  = get_u32_be(buf + 12);
    return r;
}

}  // namespace gn::link::portmap::nat_pmp
