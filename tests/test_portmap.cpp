// SPDX-License-Identifier: Apache-2.0
/// @file   plugins/links/portmap/tests/test_portmap.cpp
/// @brief  Unit coverage for NAT-PMP / PCP wire codecs and the
///         discovery / request fallback path when no gateway is
///         reachable.

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <cstring>

#include "../nat_pmp.hpp"
#include "../pcp.hpp"
#include "../portmap.hpp"

using gn::link::portmap::PortMap;
namespace nat_pmp = gn::link::portmap::nat_pmp;
namespace pcp     = gn::link::portmap::pcp;

namespace {

std::uint16_t be_u16(const std::uint8_t* p) {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(p[0]) << 8) | p[1]);
}

std::uint32_t be_u32(const std::uint8_t* p) {
    return (static_cast<std::uint32_t>(p[0]) << 24) |
           (static_cast<std::uint32_t>(p[1]) << 16) |
           (static_cast<std::uint32_t>(p[2]) <<  8) |
            static_cast<std::uint32_t>(p[3]);
}

}  // namespace

TEST(PortMap, NatPmpEncodesRequest) {
    nat_pmp::MapRequest req{};
    req.protocol      = GN_PORTMAP_UDP;
    req.int_port      = 4242;
    req.ext_port_hint = 0;
    req.lifetime_s    = 7200;

    const auto bytes = nat_pmp::encode_map_request(req);
    ASSERT_EQ(bytes.size(), 12u);
    EXPECT_EQ(bytes[0], nat_pmp::kVersion);
    EXPECT_EQ(bytes[1], nat_pmp::kOpMapUdp);
    EXPECT_EQ(bytes[2], 0u);
    EXPECT_EQ(bytes[3], 0u);
    EXPECT_EQ(be_u16(bytes.data() + 4), 4242u);
    EXPECT_EQ(be_u16(bytes.data() + 6), 0u);
    EXPECT_EQ(be_u32(bytes.data() + 8), 7200u);

    req.protocol = GN_PORTMAP_TCP;
    const auto tcp = nat_pmp::encode_map_request(req);
    EXPECT_EQ(tcp[1], nat_pmp::kOpMapTcp);

    const auto ext = nat_pmp::encode_external_request();
    ASSERT_EQ(ext.size(), 12u);
    EXPECT_EQ(ext[0], nat_pmp::kVersion);
    EXPECT_EQ(ext[1], nat_pmp::kOpExternalReq);
}

TEST(PortMap, NatPmpDecodesMapResponse) {
    std::array<std::uint8_t, 16> wire{};
    wire[0] = nat_pmp::kVersion;
    wire[1] = static_cast<std::uint8_t>(nat_pmp::kOpReplyMask |
                                         nat_pmp::kOpMapUdp);
    wire[2] = 0; wire[3] = 0;                // result_code = 0
    wire[4] = 0; wire[5] = 0; wire[6] = 0; wire[7] = 1;  // epoch = 1
    wire[8] = 0x10; wire[9] = 0x92;           // int_port  = 4242
    wire[10] = 0x10; wire[11] = 0x93;          // ext_port = 4243
    wire[12] = 0; wire[13] = 0;
    wire[14] = 0x1C; wire[15] = 0x20;          // lifetime  = 7200

    const auto resp = nat_pmp::decode_map_response(wire.data(), wire.size());
    ASSERT_TRUE(resp.has_value());
    EXPECT_TRUE(resp->is_map);
    EXPECT_EQ(resp->protocol, GN_PORTMAP_UDP);
    EXPECT_EQ(resp->result_code, 0u);
    EXPECT_EQ(resp->int_port, 4242u);
    EXPECT_EQ(resp->ext_port, 4243u);
    EXPECT_EQ(resp->lifetime_s, 7200u);
}

TEST(PortMap, NatPmpRejectsBadFrames) {
    std::array<std::uint8_t, 16> wire{};
    wire[0] = nat_pmp::kVersion;
    wire[1] = nat_pmp::kOpMapUdp;  // no reply bit
    EXPECT_FALSE(nat_pmp::decode_map_response(wire.data(), wire.size())
                      .has_value());

    wire[0] = 5;                    // wrong version
    wire[1] = nat_pmp::kOpReplyMask | nat_pmp::kOpMapUdp;
    EXPECT_FALSE(nat_pmp::decode_map_response(wire.data(), wire.size())
                      .has_value());

    EXPECT_FALSE(nat_pmp::decode_map_response(wire.data(), 8).has_value());
}

TEST(PortMap, PcpEncodesMapRequest) {
    pcp::MapRequest req{};
    req.protocol      = GN_PORTMAP_TCP;
    req.int_port      = 4242;
    req.ext_port_hint = 4243;
    req.lifetime_s    = 7200;
    req.client_ip_v6  = pcp::ipv4_mapped("192.168.1.10");
    for (std::size_t i = 0; i < req.nonce.size(); ++i) {
        req.nonce[i] = static_cast<std::uint8_t>(0xA0 + i);
    }

    const auto bytes = pcp::encode_map_request(req);
    ASSERT_EQ(bytes.size(), pcp::kMapRequestSize);

    EXPECT_EQ(bytes[0], pcp::kVersion);
    EXPECT_EQ(bytes[1], pcp::kOpMap);
    EXPECT_EQ(be_u32(bytes.data() + 4), 7200u);
    // Client IP is the IPv4-mapped IPv6 of 192.168.1.10.
    EXPECT_EQ(bytes[8 + 10], 0xff);
    EXPECT_EQ(bytes[8 + 11], 0xff);
    EXPECT_EQ(bytes[8 + 12], 192u);
    EXPECT_EQ(bytes[8 + 13], 168u);
    EXPECT_EQ(bytes[8 + 14], 1u);
    EXPECT_EQ(bytes[8 + 15], 10u);

    const std::uint8_t* body = bytes.data() + pcp::kRequestHeader;
    for (std::size_t i = 0; i < 12; ++i) {
        EXPECT_EQ(body[i], static_cast<std::uint8_t>(0xA0 + i));
    }
    EXPECT_EQ(body[12], 6u);          // TCP IANA protocol number
    EXPECT_EQ(be_u16(body + 16), 4242u);
    EXPECT_EQ(be_u16(body + 18), 4243u);
    for (std::size_t i = 20; i < 36; ++i) {
        EXPECT_EQ(body[i], 0u);
    }
}

TEST(PortMap, PcpDecodesMapResponse) {
    std::array<std::uint8_t, pcp::kMapRequestSize> wire{};
    wire[0] = pcp::kVersion;
    wire[1] = static_cast<std::uint8_t>(0x80 | pcp::kOpMap);
    wire[2] = 0;
    wire[3] = 0;  // SUCCESS
    wire[4] = 0; wire[5] = 0; wire[6] = 0x1C; wire[7] = 0x20;  // lifetime
    wire[8] = 0; wire[9] = 0; wire[10] = 0; wire[11] = 1;       // epoch

    std::uint8_t* body = wire.data() + pcp::kRequestHeader;
    for (std::size_t i = 0; i < 12; ++i) {
        body[i] = static_cast<std::uint8_t>(0xB0 + i);
    }
    body[12] = 17;                            // UDP
    body[16] = 0x10; body[17] = 0x92;         // int_port = 4242
    body[18] = 0x10; body[19] = 0x93;         // ext_port = 4243
    body[20 + 10] = 0xff;
    body[20 + 11] = 0xff;
    body[20 + 12] = 203; body[20 + 13] = 0; body[20 + 14] = 113; body[20 + 15] = 7;

    const auto resp = pcp::decode_map_response(wire.data(), wire.size());
    ASSERT_TRUE(resp.has_value());
    EXPECT_EQ(resp->protocol, GN_PORTMAP_UDP);
    EXPECT_EQ(resp->int_port, 4242u);
    EXPECT_EQ(resp->ext_port, 4243u);
    EXPECT_EQ(resp->lifetime_s, 7200u);
    EXPECT_EQ(pcp::format_ip(resp->ext_ip_v6), "203.0.113.7");
}

TEST(PortMap, PcpFormatIpv4Mapped) {
    const auto bytes = pcp::ipv4_mapped("10.0.0.1");
    EXPECT_EQ(pcp::format_ip(bytes), "10.0.0.1");
}

TEST(PortMap, DiscoveryHandlesNoGateway) {
    PortMap p;
    // 0.0.0.0 is unroutable on every host; the probe must fail without
    // crashing and `supported_protocols` must return 0.
    p.set_gateway_override("0.0.0.0");
    EXPECT_EQ(p.supported_protocols(), 0u);

    gn_portmap_mapping_t out{};
    EXPECT_EQ(p.request(GN_PORTMAP_UDP, 4242, 0, 60, &out), -1);
    EXPECT_EQ(p.release(GN_PORTMAP_UDP, 4242), 0);
}

TEST(PortMap, EmptyGatewaySkipsProbe) {
    PortMap p;
    // Pin the supported mask so we know request() exits on gateway,
    // not on the cached zero from probe_protocols.
    p.set_supported_protocols_override(GN_PORTMAP_PROTO_NATPMP);
    p.set_gateway_override("");  // explicit empty disables override

    gn_portmap_mapping_t out{};
    // Without a default route the discover_default_gateway() path
    // returns empty and request() short-circuits to -1.
    const int rc = p.request(GN_PORTMAP_UDP, 4242, 0, 60, &out);
    EXPECT_TRUE(rc == -1 || rc == 0);
}

