// SPDX-License-Identifier: Apache-2.0
/// @file   plugins/links/portmap/tests/test_upnp_igd.cpp
/// @brief  Unit coverage for the UPnP IGD codec — SSDP M-SEARCH
///         packet, SOAP envelope shape, response parsing. The single
///         live-router integration test is gated on
///         `GN_PORTMAP_UPNP_LIVE_TEST` so CI never depends on a real
///         router being on the loop. To run it locally, set the env
///         var and invoke ctest with the `-R UpnpIgd.Live` filter.

#include <gtest/gtest.h>

#include <cstdlib>
#include <cstdint>
#include <string>

#include "../upnp_igd.hpp"

namespace upnp = gn::link::portmap::upnp_igd;

TEST(UpnpIgd, MsearchPacketIsByteExact) {
    // The exact RFC 1037 / UPnP DA shape — header ordering, single
    // colon-space, CRLF on every line, and a trailing CRLF.
    const std::string expected =
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        "MAN: \"ssdp:discover\"\r\n"
        "MX: 2\r\n"
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
        "\r\n";
    EXPECT_EQ(upnp::build_ssdp_msearch(), expected);
}

TEST(UpnpIgd, AddPortMappingEnvelopeIsWellFormed) {
    const std::string env = upnp::build_add_port_mapping_envelope(
        upnp::kWanIpConnectionV1,
        GN_PORTMAP_UDP,
        /*int_port=*/4242,
        /*ext_port=*/4243,
        /*internal_client_ipv4=*/"192.168.1.10",
        /*lifetime_s=*/7200,
        /*description=*/"goodnet");

    // Top-level envelope and SOAPACTION-bearing element.
    EXPECT_NE(env.find("<?xml version=\"1.0\"?>"), std::string::npos);
    EXPECT_NE(env.find("<s:Envelope"), std::string::npos);
    EXPECT_NE(env.find("<s:Body>"), std::string::npos);
    EXPECT_NE(env.find("<u:AddPortMapping xmlns:u=\""
                       "urn:schemas-upnp-org:service:WANIPConnection:1\">"),
              std::string::npos);

    // Required parameters in IGD order.
    EXPECT_NE(env.find("<NewRemoteHost></NewRemoteHost>"), std::string::npos);
    EXPECT_NE(env.find("<NewExternalPort>4243</NewExternalPort>"),
              std::string::npos);
    EXPECT_NE(env.find("<NewProtocol>UDP</NewProtocol>"), std::string::npos);
    EXPECT_NE(env.find("<NewInternalPort>4242</NewInternalPort>"),
              std::string::npos);
    EXPECT_NE(env.find("<NewInternalClient>192.168.1.10</NewInternalClient>"),
              std::string::npos);
    EXPECT_NE(env.find("<NewEnabled>1</NewEnabled>"), std::string::npos);
    EXPECT_NE(env.find("<NewPortMappingDescription>goodnet</"
                       "NewPortMappingDescription>"),
              std::string::npos);
    EXPECT_NE(env.find("<NewLeaseDuration>7200</NewLeaseDuration>"),
              std::string::npos);

    EXPECT_NE(env.find("</u:AddPortMapping>"), std::string::npos);
    EXPECT_NE(env.find("</s:Body>"), std::string::npos);
    EXPECT_NE(env.find("</s:Envelope>"), std::string::npos);
}

TEST(UpnpIgd, AddPortMappingTcpRendersUppercaseProtocol) {
    const std::string env = upnp::build_add_port_mapping_envelope(
        upnp::kWanIpConnectionV1,
        GN_PORTMAP_TCP, 80, 80, "10.0.0.1", 0, "x");
    EXPECT_NE(env.find("<NewProtocol>TCP</NewProtocol>"), std::string::npos);
    EXPECT_NE(env.find("<NewLeaseDuration>0</NewLeaseDuration>"),
              std::string::npos);
}

TEST(UpnpIgd, DeletePortMappingEnvelopeIsWellFormed) {
    const std::string env = upnp::build_delete_port_mapping_envelope(
        upnp::kWanIpConnectionV1, GN_PORTMAP_UDP, 4243);
    EXPECT_NE(env.find("<u:DeletePortMapping xmlns:u=\""
                       "urn:schemas-upnp-org:service:WANIPConnection:1\">"),
              std::string::npos);
    EXPECT_NE(env.find("<NewExternalPort>4243</NewExternalPort>"),
              std::string::npos);
    EXPECT_NE(env.find("<NewProtocol>UDP</NewProtocol>"), std::string::npos);
    EXPECT_NE(env.find("</u:DeletePortMapping>"), std::string::npos);
}

TEST(UpnpIgd, GetExternalIpEnvelopeIsWellFormed) {
    const std::string env = upnp::build_get_external_ip_envelope(
        upnp::kWanIpConnectionV1);
    EXPECT_NE(env.find("<u:GetExternalIPAddress xmlns:u=\""
                       "urn:schemas-upnp-org:service:WANIPConnection:1\">"),
              std::string::npos);
    EXPECT_NE(env.find("</u:GetExternalIPAddress>"), std::string::npos);
}

TEST(UpnpIgd, ExtractsLocationFromSsdpResponse) {
    const std::string ssdp =
        "HTTP/1.1 200 OK\r\n"
        "CACHE-CONTROL: max-age=1800\r\n"
        "EXT:\r\n"
        "LOCATION: http://192.168.1.1:5000/rootDesc.xml\r\n"
        "SERVER: Linux/2.6 UPnP/1.0 ExampleRouter/1.0\r\n"
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
        "USN: uuid:deadbeef::urn:schemas-upnp-org:device:"
        "InternetGatewayDevice:1\r\n"
        "\r\n";
    EXPECT_EQ(upnp::extract_ssdp_location(ssdp),
              "http://192.168.1.1:5000/rootDesc.xml");
}

TEST(UpnpIgd, ExtractsLocationCaseInsensitive) {
    const std::string ssdp =
        "HTTP/1.1 200 OK\r\n"
        "location: http://10.0.0.1/desc\r\n\r\n";
    EXPECT_EQ(upnp::extract_ssdp_location(ssdp), "http://10.0.0.1/desc");
}

TEST(UpnpIgd, ParsesExternalIpFromSoapBody) {
    const std::string body =
        "<?xml version=\"1.0\"?>"
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\">"
        "<s:Body>"
        "<u:GetExternalIPAddressResponse xmlns:u=\""
        "urn:schemas-upnp-org:service:WANIPConnection:1\">"
        "<NewExternalIPAddress>198.51.100.5</NewExternalIPAddress>"
        "</u:GetExternalIPAddressResponse>"
        "</s:Body></s:Envelope>";
    EXPECT_EQ(upnp::extract_external_ip(body), "198.51.100.5");
}

TEST(UpnpIgd, ExtractsSoapErrorCode) {
    const std::string fault =
        "<?xml version=\"1.0\"?>"
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\">"
        "<s:Body><s:Fault>"
        "<faultcode>s:Client</faultcode>"
        "<faultstring>UPnPError</faultstring>"
        "<detail>"
        "<UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\">"
        "<errorCode>725</errorCode>"
        "<errorDescription>OnlyPermanentLeasesSupported</errorDescription>"
        "</UPnPError>"
        "</detail>"
        "</s:Fault></s:Body></s:Envelope>";
    const auto err = upnp::extract_soap_error_code(fault);
    ASSERT_TRUE(err.has_value());
    EXPECT_EQ(*err, 725);
}

TEST(UpnpIgd, ParsesHttpUrl) {
    std::string host;
    std::uint16_t port = 0;
    std::string path;
    ASSERT_TRUE(upnp::parse_http_url(
        "http://192.168.1.1:5000/rootDesc.xml",
        &host, &port, &path));
    EXPECT_EQ(host, "192.168.1.1");
    EXPECT_EQ(port, 5000);
    EXPECT_EQ(path, "/rootDesc.xml");

    ASSERT_TRUE(upnp::parse_http_url(
        "http://gateway.local/desc", &host, &port, &path));
    EXPECT_EQ(host, "gateway.local");
    EXPECT_EQ(port, 80);
    EXPECT_EQ(path, "/desc");

    ASSERT_TRUE(upnp::parse_http_url(
        "http://10.0.0.1", &host, &port, &path));
    EXPECT_EQ(host, "10.0.0.1");
    EXPECT_EQ(port, 80);
    EXPECT_EQ(path, "/");

    // Reject https — we don't terminate TLS.
    EXPECT_FALSE(upnp::parse_http_url(
        "https://example.org/desc", &host, &port, &path));

    // Reject garbage.
    EXPECT_FALSE(upnp::parse_http_url("not a url", &host, &port, &path));
}

TEST(UpnpIgd, ResolvesAbsoluteRefUnchanged) {
    EXPECT_EQ(upnp::resolve_url("http://192.168.1.1:5000/root.xml",
                                "http://example.org/foo"),
              "http://example.org/foo");
}

TEST(UpnpIgd, ResolvesRootRelativeRef) {
    EXPECT_EQ(upnp::resolve_url("http://192.168.1.1:5000/root.xml",
                                "/control/WANIPCn"),
              "http://192.168.1.1:5000/control/WANIPCn");
}

TEST(UpnpIgd, ResolvesPathRelativeRef) {
    EXPECT_EQ(upnp::resolve_url("http://10.0.0.1/igd/root.xml",
                                "control/WANIPCn"),
              "http://10.0.0.1/igd/control/WANIPCn");
}

TEST(UpnpIgd, ExtractsWanIpServiceV1) {
    const std::string desc =
        "<?xml version=\"1.0\"?>"
        "<root xmlns=\"urn:schemas-upnp-org:device-1-0\">"
        "<device>"
        "<deviceType>urn:schemas-upnp-org:device:"
        "InternetGatewayDevice:1</deviceType>"
        "<serviceList>"
        "<service>"
        "<serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1"
        "</serviceType>"
        "<controlURL>/ignored</controlURL>"
        "</service>"
        "</serviceList>"
        "<deviceList>"
        "<device>"
        "<deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>"
        "<deviceList>"
        "<device>"
        "<deviceType>urn:schemas-upnp-org:device:"
        "WANConnectionDevice:1</deviceType>"
        "<serviceList>"
        "<service>"
        "<serviceType>urn:schemas-upnp-org:service:"
        "WANIPConnection:1</serviceType>"
        "<controlURL>/upnp/control/WANIPConn1</controlURL>"
        "</service>"
        "</serviceList>"
        "</device>"
        "</deviceList>"
        "</device>"
        "</deviceList>"
        "</device>"
        "</root>";
    auto svc = upnp::extract_wan_ip_service(
        desc, "http://192.168.1.1:5000/rootDesc.xml");
    ASSERT_TRUE(svc.has_value());
    EXPECT_EQ(svc->service_type,
              "urn:schemas-upnp-org:service:WANIPConnection:1");
    EXPECT_EQ(svc->control_url,
              "http://192.168.1.1:5000/upnp/control/WANIPConn1");
}

TEST(UpnpIgd, ExtractsWanIpServiceV2Fallback) {
    const std::string desc =
        "<root>"
        "<serviceList>"
        "<service>"
        "<serviceType>urn:schemas-upnp-org:service:"
        "WANIPConnection:2</serviceType>"
        "<controlURL>http://10.0.0.1:8000/ctl/IPConn</controlURL>"
        "</service>"
        "</serviceList>"
        "</root>";
    auto svc = upnp::extract_wan_ip_service(
        desc, "http://10.0.0.1:8000/desc.xml");
    ASSERT_TRUE(svc.has_value());
    EXPECT_EQ(svc->service_type,
              "urn:schemas-upnp-org:service:WANIPConnection:2");
    // Absolute control URL preserved unchanged.
    EXPECT_EQ(svc->control_url, "http://10.0.0.1:8000/ctl/IPConn");
}

TEST(UpnpIgd, ExtractsWanIpServicePrefersV1OverV2) {
    const std::string desc =
        "<root><serviceList>"
        "<service>"
        "<serviceType>urn:schemas-upnp-org:service:"
        "WANIPConnection:2</serviceType>"
        "<controlURL>/v2</controlURL>"
        "</service>"
        "<service>"
        "<serviceType>urn:schemas-upnp-org:service:"
        "WANIPConnection:1</serviceType>"
        "<controlURL>/v1</controlURL>"
        "</service>"
        "</serviceList></root>";
    auto svc = upnp::extract_wan_ip_service(
        desc, "http://192.168.1.1/desc");
    ASSERT_TRUE(svc.has_value());
    EXPECT_EQ(svc->service_type,
              "urn:schemas-upnp-org:service:WANIPConnection:1");
    EXPECT_EQ(svc->control_url, "http://192.168.1.1/v1");
}

TEST(UpnpIgd, RejectsDeviceWithoutWanIpConnection) {
    const std::string desc =
        "<root><serviceList>"
        "<service>"
        "<serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1"
        "</serviceType>"
        "<controlURL>/l3</controlURL>"
        "</service>"
        "</serviceList></root>";
    EXPECT_FALSE(
        upnp::extract_wan_ip_service(desc, "http://192.168.1.1/").has_value());
}

// Live integration smoke test. The runner skips when the env var is
// unset, so CI without a real router stays green.
//
// To run against a real router on the LAN:
//   GN_PORTMAP_UPNP_LIVE_TEST=1 ctest --test-dir build -R UpnpIgd.Live --output-on-failure
TEST(UpnpIgd, Live) {
    if (std::getenv("GN_PORTMAP_UPNP_LIVE_TEST") == nullptr) {
        GTEST_SKIP() << "GN_PORTMAP_UPNP_LIVE_TEST unset — skipping.";
    }
    auto svc = upnp::discover();
    ASSERT_TRUE(svc.has_value())
        << "SSDP discovery returned no UPnP IGD on this LAN.";
    EXPECT_FALSE(svc->control_url.empty());
    EXPECT_FALSE(svc->local_ipv4.empty());

    auto mapping = upnp::add_mapping(
        *svc, GN_PORTMAP_UDP,
        /*int_port=*/55555,
        /*ext_port_hint=*/55555,
        /*lifetime_s=*/120);
    ASSERT_TRUE(mapping.has_value());
    EXPECT_FALSE(mapping->ext_ip.empty());
    EXPECT_EQ(mapping->ext_port, 55555);

    EXPECT_TRUE(upnp::delete_mapping(*svc, GN_PORTMAP_UDP, 55555));
}
