// SPDX-License-Identifier: Apache-2.0
/// @file   plugins/links/portmap/upnp_igd.cpp
/// @brief  UPnP IGD client — SSDP discovery + minimal HTTP/1.1 client
///         + hand-rolled SOAP envelopes for WANIPConnection:1 (with a
///         transparent :2 fallback). No external XML / HTTP deps.
///
/// Wire details mirror what miniupnpc emits on the same network — the
/// envelope is intentionally compact (no superfluous whitespace,
/// xsi:type tags, or schemaLocation hints) because the more variation
/// we add the more router firmwares mis-parse the request.

#include "upnp_igd.hpp"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace gn::link::portmap::upnp_igd {

namespace {

constexpr std::chrono::milliseconds kSsdpReadTimeout{
    static_cast<long>((kSsdpMxSeconds + 1) * 1000)};
constexpr std::chrono::milliseconds kHttpTimeout{5000};

const char* protocol_name(gn_portmap_protocol_t p) noexcept {
    return p == GN_PORTMAP_TCP ? "TCP" : "UDP";
}

std::string to_lower_copy(std::string_view s) noexcept {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        out.push_back(static_cast<char>(std::tolower(
            static_cast<unsigned char>(c))));
    }
    return out;
}

bool iequals(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

/// Trim ASCII whitespace from both ends.
std::string trim(std::string s) noexcept {
    auto is_ws = [](unsigned char c) {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n';
    };
    while (!s.empty() && is_ws(static_cast<unsigned char>(s.front()))) {
        s.erase(s.begin());
    }
    while (!s.empty() && is_ws(static_cast<unsigned char>(s.back()))) {
        s.pop_back();
    }
    return s;
}

/// Find a tag's text content. Case-insensitive on the tag name, ignores
/// namespace prefixes (`<u:Foo>` matches a `tag` of `"Foo"`). Returns
/// empty string when missing; `out_pos` is set to position past the
/// closing tag (or `npos` on miss) so callers can iterate.
std::string find_tag_text(const std::string& xml,
                          std::string_view   tag,
                          std::size_t        start,
                          std::size_t*       out_pos) noexcept {
    const std::string lower = to_lower_copy(xml);
    const std::string ltag  = to_lower_copy(tag);
    std::size_t pos = start;
    while (pos < lower.size()) {
        const std::size_t lt = lower.find('<', pos);
        if (lt == std::string::npos) break;
        std::size_t cursor = lt + 1;
        // Skip optional namespace prefix `ns:`.
        const std::size_t name_start = cursor;
        while (cursor < lower.size() &&
               (std::isalnum(static_cast<unsigned char>(lower[cursor])) ||
                lower[cursor] == '_' || lower[cursor] == '-' ||
                lower[cursor] == ':')) {
            ++cursor;
        }
        std::string_view name(lower.data() + name_start, cursor - name_start);
        // Drop namespace prefix.
        const std::size_t colon = name.find(':');
        if (colon != std::string_view::npos) {
            name.remove_prefix(colon + 1);
        }
        if (name != ltag) {
            pos = lt + 1;
            continue;
        }
        // Skip attributes up to '>'.
        const std::size_t gt = xml.find('>', cursor);
        if (gt == std::string::npos) break;
        // Self-closing: `<foo/>` → empty text.
        if (gt > 0 && xml[gt - 1] == '/') {
            if (out_pos) *out_pos = gt + 1;
            return {};
        }
        const std::size_t close = lower.find('<', gt + 1);
        if (close == std::string::npos) break;
        std::string text = xml.substr(gt + 1, close - (gt + 1));
        // Position past the closing tag.
        const std::size_t close_gt = xml.find('>', close);
        if (out_pos) {
            *out_pos = close_gt == std::string::npos ? close
                                                      : close_gt + 1;
        }
        return text;
    }
    if (out_pos) *out_pos = std::string::npos;
    return {};
}

/// Connect TCP, blocking, with `kHttpTimeout`. Returns the fd or -1.
int tcp_connect(const std::string& host, std::uint16_t port) noexcept {
    if (host.empty()) return -1;

    addrinfo hints{};
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* ai = nullptr;
    char port_buf[16];
    std::snprintf(port_buf, sizeof(port_buf), "%u",
                  static_cast<unsigned>(port));
    if (::getaddrinfo(host.c_str(), port_buf, &hints, &ai) != 0 || !ai) {
        return -1;
    }

    int fd = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd < 0) {
        ::freeaddrinfo(ai);
        return -1;
    }
    // Non-blocking connect so we can apply a timeout via poll().
    const int flags = ::fcntl(fd, F_GETFL, 0);
    ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    int rc = ::connect(fd, ai->ai_addr, ai->ai_addrlen);
    if (rc < 0 && errno != EINPROGRESS) {
        ::close(fd);
        ::freeaddrinfo(ai);
        return -1;
    }
    ::freeaddrinfo(ai);

    if (rc < 0) {
        pollfd p{};
        p.fd     = fd;
        p.events = POLLOUT;
        rc = ::poll(&p, 1, static_cast<int>(kHttpTimeout.count()));
        if (rc <= 0 || (p.revents & POLLOUT) == 0) {
            ::close(fd);
            return -1;
        }
        int err = 0;
        socklen_t elen = sizeof(err);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 ||
            err != 0) {
            ::close(fd);
            return -1;
        }
    }
    // Back to blocking — read/write loops apply poll() themselves.
    ::fcntl(fd, F_SETFL, flags);
    return fd;
}

/// Write the full buffer; returns false on partial write / timeout.
bool send_all(int fd, const char* data, std::size_t size) noexcept {
    std::size_t off = 0;
    while (off < size) {
        pollfd p{};
        p.fd     = fd;
        p.events = POLLOUT;
        if (::poll(&p, 1, static_cast<int>(kHttpTimeout.count())) <= 0) {
            return false;
        }
        const ssize_t n = ::send(fd, data + off, size - off, MSG_NOSIGNAL);
        if (n <= 0) return false;
        off += static_cast<std::size_t>(n);
    }
    return true;
}

/// Read until EOF or `kHttpTimeout`. Caps total bytes at 64 KiB —
/// device descriptions and SOAP responses are well below that.
std::string recv_all(int fd) noexcept {
    constexpr std::size_t kMaxResponse = 64 * 1024;
    std::string out;
    out.reserve(4096);
    char buf[4096];
    while (out.size() < kMaxResponse) {
        pollfd p{};
        p.fd     = fd;
        p.events = POLLIN;
        const int rc = ::poll(&p, 1, static_cast<int>(kHttpTimeout.count()));
        if (rc <= 0) break;
        const ssize_t n = ::recv(fd, buf,
                                  std::min(sizeof(buf),
                                           kMaxResponse - out.size()),
                                  0);
        if (n <= 0) break;
        out.append(buf, static_cast<std::size_t>(n));
    }
    return out;
}

/// Result of `http_round_trip`: HTTP status code, separated body. An
/// empty `body` with `status == 0` means transport failure.
struct HttpResponse {
    int         status = 0;
    std::string headers;
    std::string body;
};

/// Split an HTTP/1.x message at the CRLFCRLF boundary, parse the
/// status code from the first line.
HttpResponse parse_http(const std::string& raw) noexcept {
    HttpResponse r{};
    const std::size_t sep = raw.find("\r\n\r\n");
    if (sep == std::string::npos) {
        return r;
    }
    r.headers = raw.substr(0, sep);
    r.body    = raw.substr(sep + 4);
    const std::size_t eol = r.headers.find("\r\n");
    const std::string status_line = eol == std::string::npos
                                      ? r.headers
                                      : r.headers.substr(0, eol);
    // HTTP/1.1 200 OK
    const std::size_t sp1 = status_line.find(' ');
    if (sp1 == std::string::npos) return r;
    const std::size_t sp2 = status_line.find(' ', sp1 + 1);
    const std::string code = status_line.substr(
        sp1 + 1, (sp2 == std::string::npos ? std::string::npos
                                            : sp2 - sp1 - 1));
    r.status = std::atoi(code.c_str());
    return r;
}

/// One-shot HTTP/1.0 request — we don't reuse connections so 1.0 with
/// `Connection: close` keeps the read loop simple (server closes when
/// the body is fully written).
HttpResponse http_request(const std::string& host,
                          std::uint16_t      port,
                          const std::string& method,
                          const std::string& path,
                          const std::string& extra_headers,
                          const std::string& body) noexcept {
    HttpResponse fail{};
    int fd = tcp_connect(host, port);
    if (fd < 0) return fail;

    std::string req;
    req.reserve(256 + body.size());
    req.append(method).append(" ").append(path).append(" HTTP/1.1\r\n");
    req.append("Host: ").append(host);
    if (port != 80) {
        char pb[16];
        std::snprintf(pb, sizeof(pb), ":%u", static_cast<unsigned>(port));
        req.append(pb);
    }
    req.append("\r\n");
    req.append("User-Agent: goodnet-portmap/1.0\r\n");
    req.append("Connection: close\r\n");
    if (!body.empty()) {
        char cl[64];
        std::snprintf(cl, sizeof(cl), "Content-Length: %zu\r\n",
                       body.size());
        req.append(cl);
    }
    if (!extra_headers.empty()) {
        req.append(extra_headers);
        if (extra_headers.size() < 2 ||
            extra_headers.substr(extra_headers.size() - 2) != "\r\n") {
            req.append("\r\n");
        }
    }
    req.append("\r\n");
    req.append(body);

    if (!send_all(fd, req.data(), req.size())) {
        ::close(fd);
        return fail;
    }
    const std::string raw = recv_all(fd);
    ::close(fd);
    return parse_http(raw);
}

}  // namespace

std::string build_ssdp_msearch() noexcept {
    // Trailing blank line is part of the spec: M-SEARCH ends with
    // CRLFCRLF just like any HTTP/1.1 request.
    std::string out;
    out.reserve(160);
    out.append("M-SEARCH * HTTP/1.1\r\n");
    out.append("HOST: 239.255.255.250:1900\r\n");
    out.append("MAN: \"ssdp:discover\"\r\n");
    char mx[24];
    std::snprintf(mx, sizeof(mx), "MX: %d\r\n", kSsdpMxSeconds);
    out.append(mx);
    out.append("ST: ").append(kSsdpSearchTarget).append("\r\n");
    out.append("\r\n");
    return out;
}

std::string build_add_port_mapping_envelope(
    const std::string&    service_type,
    gn_portmap_protocol_t protocol,
    std::uint16_t         int_port,
    std::uint16_t         ext_port,
    const std::string&    internal_client_ipv4,
    std::uint32_t         lifetime_s,
    const std::string&    description) noexcept {
    char body[1024];
    std::snprintf(body, sizeof(body),
        "<?xml version=\"1.0\"?>\r\n"
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\""
        " s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
        "<s:Body>"
        "<u:AddPortMapping xmlns:u=\"%s\">"
        "<NewRemoteHost></NewRemoteHost>"
        "<NewExternalPort>%u</NewExternalPort>"
        "<NewProtocol>%s</NewProtocol>"
        "<NewInternalPort>%u</NewInternalPort>"
        "<NewInternalClient>%s</NewInternalClient>"
        "<NewEnabled>1</NewEnabled>"
        "<NewPortMappingDescription>%s</NewPortMappingDescription>"
        "<NewLeaseDuration>%u</NewLeaseDuration>"
        "</u:AddPortMapping>"
        "</s:Body>"
        "</s:Envelope>\r\n",
        service_type.c_str(),
        static_cast<unsigned>(ext_port),
        protocol_name(protocol),
        static_cast<unsigned>(int_port),
        internal_client_ipv4.c_str(),
        description.c_str(),
        static_cast<unsigned>(lifetime_s));
    return std::string(body);
}

std::string build_delete_port_mapping_envelope(
    const std::string&    service_type,
    gn_portmap_protocol_t protocol,
    std::uint16_t         ext_port) noexcept {
    char body[640];
    std::snprintf(body, sizeof(body),
        "<?xml version=\"1.0\"?>\r\n"
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\""
        " s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
        "<s:Body>"
        "<u:DeletePortMapping xmlns:u=\"%s\">"
        "<NewRemoteHost></NewRemoteHost>"
        "<NewExternalPort>%u</NewExternalPort>"
        "<NewProtocol>%s</NewProtocol>"
        "</u:DeletePortMapping>"
        "</s:Body>"
        "</s:Envelope>\r\n",
        service_type.c_str(),
        static_cast<unsigned>(ext_port),
        protocol_name(protocol));
    return std::string(body);
}

std::string build_get_external_ip_envelope(
    const std::string& service_type) noexcept {
    char body[512];
    std::snprintf(body, sizeof(body),
        "<?xml version=\"1.0\"?>\r\n"
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\""
        " s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
        "<s:Body>"
        "<u:GetExternalIPAddress xmlns:u=\"%s\">"
        "</u:GetExternalIPAddress>"
        "</s:Body>"
        "</s:Envelope>\r\n",
        service_type.c_str());
    return std::string(body);
}

std::string extract_ssdp_location(const std::string& response) noexcept {
    // SSDP responses use HTTP/1.1 syntax. Walk lines, look for
    // `LOCATION:` (case-insensitive).
    std::size_t pos = 0;
    while (pos < response.size()) {
        const std::size_t eol = response.find("\r\n", pos);
        const std::string line = response.substr(
            pos, eol == std::string::npos ? std::string::npos : eol - pos);
        const std::size_t colon = line.find(':');
        if (colon != std::string::npos) {
            std::string_view name(line.data(), colon);
            if (iequals(name, "LOCATION")) {
                return trim(line.substr(colon + 1));
            }
        }
        if (eol == std::string::npos) break;
        pos = eol + 2;
    }
    return {};
}

std::string extract_external_ip(const std::string& soap_body) noexcept {
    std::size_t pos = 0;
    return trim(find_tag_text(soap_body, "NewExternalIPAddress", 0, &pos));
}

std::optional<int> extract_soap_error_code(
    const std::string& soap_body) noexcept {
    std::size_t pos = 0;
    const std::string code = find_tag_text(soap_body, "errorCode", 0, &pos);
    if (code.empty()) {
        return std::nullopt;
    }
    return std::atoi(code.c_str());
}

bool parse_http_url(const std::string& url,
                    std::string*       host,
                    std::uint16_t*     port,
                    std::string*       path) noexcept {
    constexpr std::string_view scheme = "http://";
    if (url.size() < scheme.size() ||
        to_lower_copy(url.substr(0, scheme.size())) != scheme) {
        return false;
    }
    const std::string rest = url.substr(scheme.size());
    const std::size_t slash = rest.find('/');
    const std::string authority = slash == std::string::npos
                                    ? rest
                                    : rest.substr(0, slash);
    const std::string p = slash == std::string::npos
                            ? std::string("/")
                            : rest.substr(slash);

    std::string h = authority;
    std::uint16_t pt = 80;
    const std::size_t coln = authority.find(':');
    if (coln != std::string::npos) {
        h = authority.substr(0, coln);
        const int v = std::atoi(authority.c_str() + coln + 1);
        if (v <= 0 || v > 65535) return false;
        pt = static_cast<std::uint16_t>(v);
    }
    if (h.empty()) return false;
    if (host) *host = h;
    if (port) *port = pt;
    if (path) *path = p;
    return true;
}

std::string resolve_url(const std::string& base,
                         const std::string& ref) noexcept {
    if (ref.empty()) return base;
    // Absolute http(s) URL stays as-is.
    const std::string lref = to_lower_copy(ref);
    if (lref.rfind("http://", 0) == 0 || lref.rfind("https://", 0) == 0) {
        return ref;
    }
    std::string host;
    std::uint16_t port = 80;
    std::string base_path;
    if (!parse_http_url(base, &host, &port, &base_path)) {
        return ref;
    }
    char prefix[256];
    if (port == 80) {
        std::snprintf(prefix, sizeof(prefix), "http://%s", host.c_str());
    } else {
        std::snprintf(prefix, sizeof(prefix), "http://%s:%u",
                       host.c_str(), static_cast<unsigned>(port));
    }
    if (ref.front() == '/') {
        return std::string(prefix) + ref;
    }
    // Relative — append against the directory part of base_path.
    const std::size_t slash = base_path.rfind('/');
    const std::string dir = slash == std::string::npos
                              ? std::string("/")
                              : base_path.substr(0, slash + 1);
    return std::string(prefix) + dir + ref;
}

std::optional<ServiceDescriptor> extract_wan_ip_service(
    const std::string& description_xml,
    const std::string& base_url) noexcept {
    // Walk every `<service>` block. We don't validate `<deviceType>`
    // because the spec allows several layers of nesting
    // (InternetGatewayDevice → WANDevice → WANConnectionDevice →
    // WANIPConnection) and routers vary in how they label intermediate
    // devices. The serviceType string itself is unambiguous.
    std::string preferred_type;
    std::string preferred_url;
    std::string fallback_type;
    std::string fallback_url;

    const std::string lower = to_lower_copy(description_xml);
    std::size_t pos = 0;
    while (pos < lower.size()) {
        const std::size_t open = lower.find("<service", pos);
        if (open == std::string::npos) break;
        // Make sure this is `<service>` or `<service ...>` — not
        // `<serviceList>` or `<serviceType>`.
        const std::size_t after = open + 8;
        if (after >= lower.size() ||
            (lower[after] != '>' && lower[after] != ' ' &&
             lower[after] != '\t' && lower[after] != '\r' &&
             lower[after] != '\n')) {
            pos = open + 1;
            continue;
        }
        const std::size_t close = lower.find("</service>", after);
        if (close == std::string::npos) break;
        const std::string block = description_xml.substr(open, close - open);
        std::size_t scratch = 0;
        const std::string svc_type   = trim(find_tag_text(block,
                                              "serviceType", 0, &scratch));
        const std::string ctrl_url   = trim(find_tag_text(block,
                                              "controlURL", 0, &scratch));
        if (svc_type == kWanIpConnectionV1) {
            preferred_type = svc_type;
            preferred_url  = ctrl_url;
        } else if (svc_type == kWanIpConnectionV2 && fallback_type.empty()) {
            fallback_type = svc_type;
            fallback_url  = ctrl_url;
        }
        pos = close + 10;  // past `</service>`
    }

    const std::string& svc = !preferred_type.empty() ? preferred_type
                                                       : fallback_type;
    const std::string& url = !preferred_type.empty() ? preferred_url
                                                       : fallback_url;
    if (svc.empty() || url.empty()) {
        return std::nullopt;
    }
    ServiceDescriptor d{};
    d.service_type = svc;
    d.control_url  = resolve_url(base_url, url);
    return d;
}

namespace {

/// Find the local IPv4 address that would reach `gateway_ip`.
std::string local_address_for(const std::string& gateway_ip) noexcept {
    if (gateway_ip.empty()) return {};
    int s = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return {};
    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port   = htons(1900);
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

std::optional<ServiceDescriptor> discover() noexcept {
    int s = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return std::nullopt;

    int ttl = 2;
    (void)::setsockopt(s, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));
    int reuse = 1;
    (void)::setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port   = htons(kSsdpPort);
    if (inet_pton(AF_INET, kSsdpAddress, &dst.sin_addr) != 1) {
        ::close(s);
        return std::nullopt;
    }

    const std::string packet = build_ssdp_msearch();
    if (::sendto(s, packet.data(), packet.size(), 0,
                  reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) < 0) {
        ::close(s);
        return std::nullopt;
    }

    // Iterate over arriving responses until we find one we can use.
    // Routers respond unicast back to our ephemeral source port; the
    // socket is the same one we sent from so we'll see them all.
    const auto deadline = std::chrono::steady_clock::now() +
                          kSsdpReadTimeout;
    while (true) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) break;
        const auto rem = std::chrono::duration_cast<
            std::chrono::milliseconds>(deadline - now);

        pollfd p{};
        p.fd     = s;
        p.events = POLLIN;
        const int rc = ::poll(&p, 1, static_cast<int>(rem.count()));
        if (rc <= 0) break;

        std::array<char, 2048> buf{};
        sockaddr_in src{};
        socklen_t   sl = sizeof(src);
        const ssize_t n = ::recvfrom(s, buf.data(), buf.size(), 0,
                                       reinterpret_cast<sockaddr*>(&src),
                                       &sl);
        if (n <= 0) continue;

        char gw_ip[INET_ADDRSTRLEN];
        if (inet_ntop(AF_INET, &src.sin_addr, gw_ip, sizeof(gw_ip))
                == nullptr) {
            continue;
        }
        const std::string response(buf.data(), static_cast<std::size_t>(n));
        const std::string location = extract_ssdp_location(response);
        if (location.empty()) continue;

        std::string host;
        std::uint16_t port = 80;
        std::string path;
        if (!parse_http_url(location, &host, &port, &path)) continue;

        const HttpResponse desc = http_request(
            host, port, "GET", path, "Accept: text/xml\r\n", {});
        if (desc.status != 200 || desc.body.empty()) continue;

        auto svc = extract_wan_ip_service(desc.body, location);
        if (!svc) continue;

        svc->gateway_ipv4 = gw_ip;
        svc->local_ipv4   = local_address_for(gw_ip);
        ::close(s);
        return svc;
    }

    ::close(s);
    return std::nullopt;
}

namespace {

HttpResponse soap_call(const ServiceDescriptor& svc,
                       const std::string&       action_name,
                       const std::string&       envelope) noexcept {
    std::string host;
    std::uint16_t port = 80;
    std::string path;
    if (!parse_http_url(svc.control_url, &host, &port, &path)) {
        return {};
    }
    char hdr[512];
    std::snprintf(hdr, sizeof(hdr),
        "Content-Type: text/xml; charset=\"utf-8\"\r\n"
        "SOAPACTION: \"%s#%s\"\r\n",
        svc.service_type.c_str(),
        action_name.c_str());
    return http_request(host, port, "POST", path, hdr, envelope);
}

}  // namespace

std::optional<MappingResult> add_mapping(
    const ServiceDescriptor& svc,
    gn_portmap_protocol_t    protocol,
    std::uint16_t            int_port,
    std::uint16_t            ext_port_hint,
    std::uint32_t            lifetime_s) noexcept {
    const std::uint16_t ext_port = ext_port_hint == 0 ? int_port
                                                       : ext_port_hint;
    if (svc.local_ipv4.empty()) {
        return std::nullopt;
    }
    const std::string env = build_add_port_mapping_envelope(
        svc.service_type, protocol, int_port, ext_port,
        svc.local_ipv4, lifetime_s, "goodnet");
    const HttpResponse resp = soap_call(svc, "AddPortMapping", env);
    if (resp.status != 200) {
        // Some routers cap NewLeaseDuration; the standard error for
        // unsupported non-zero leases is 725 (OnlyPermanentLeasesSupported).
        // Retry once with lifetime_s = 0 ("permanent" — in practice a
        // few minutes for most firmware) so symmetric-NAT bypass still
        // works on older v1 boxes.
        if (resp.status == 500 && lifetime_s != 0) {
            const auto err = extract_soap_error_code(resp.body);
            if (err.has_value() && *err == 725) {
                const std::string env2 = build_add_port_mapping_envelope(
                    svc.service_type, protocol, int_port, ext_port,
                    svc.local_ipv4, 0, "goodnet");
                const HttpResponse r2 = soap_call(svc, "AddPortMapping", env2);
                if (r2.status != 200) return std::nullopt;
            } else {
                return std::nullopt;
            }
        } else {
            return std::nullopt;
        }
    }

    // Follow up with GetExternalIPAddress to discover the WAN IP. The
    // AddPortMapping reply has no external-IP field, by design.
    const std::string env_ip = build_get_external_ip_envelope(svc.service_type);
    const HttpResponse rip = soap_call(svc, "GetExternalIPAddress", env_ip);
    std::string ext_ip;
    if (rip.status == 200) {
        ext_ip = extract_external_ip(rip.body);
    }

    MappingResult m{};
    m.ext_ip     = std::move(ext_ip);
    m.ext_port   = ext_port;
    m.lifetime_s = lifetime_s;
    return m;
}

bool delete_mapping(const ServiceDescriptor& svc,
                    gn_portmap_protocol_t    protocol,
                    std::uint16_t            ext_port) noexcept {
    const std::string env = build_delete_port_mapping_envelope(
        svc.service_type, protocol, ext_port);
    const HttpResponse r = soap_call(svc, "DeletePortMapping", env);
    return r.status == 200;
}

}  // namespace gn::link::portmap::upnp_igd
