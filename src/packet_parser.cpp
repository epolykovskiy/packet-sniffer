#include "sniffer/packet_parser.h"

#include <algorithm>
#include <arpa/inet.h>
#include <cstring>
#include <pcap.h>

namespace sniffer {
namespace {
unsigned read16(const std::uint8_t *p) {
    return (p[0] << 8) | p[1];
}

std::string address(int family, const std::uint8_t *p) {
    char buffer[INET6_ADDRSTRLEN];
    return inet_ntop(family, p, buffer, sizeof(buffer)) ? buffer : "";
}
}

bool PacketParser::supports(int link) const {
    return link == DLT_EN10MB || link == DLT_NULL || link == DLT_LOOP || link == DLT_RAW ||
           link == DLT_LINUX_SLL
#ifdef DLT_LINUX_SLL2
           || link == DLT_LINUX_SLL2
#endif
        ;
}

PacketInfo PacketParser::parse(int link, const std::uint8_t *p, std::size_t n) const {
    PacketInfo info;
    info.caplen = info.len = n;
    auto invalid = [&] {
        info.parseError = true;
        return info;
    };
    if (!supports(link) || !p || !n)
        return invalid();

    unsigned type = 0;
    if (link == DLT_NULL || link == DLT_LOOP) {
        if (n < 4)
            return invalid();
        std::uint32_t family;
        std::memcpy(&family, p, 4);
        if (link == DLT_LOOP)
            family = ntohl(family);
        if (family != AF_INET && family != AF_INET6)
            return info;
        type = family == AF_INET ? 0x0800 : 0x86dd;
        p += 4;
        n -= 4;
    } else if (link == DLT_RAW) {
        type = (p[0] >> 4) == 4 ? 0x0800 : 0x86dd;
    } else {
        const unsigned header = link == DLT_EN10MB ? 14 : link == DLT_LINUX_SLL ? 16 : 20;
        if (n < header)
            return invalid();
        type = read16(p + (header == 20 ? 0 : header - 2));
        p += header;
        n -= header;
        while (type == 0x8100 || type == 0x88a8) {
            if (n < 4)
                return invalid();
            type = read16(p + 2);
            p += 4;
            n -= 4;
        }
    }

    unsigned protocol;
    if (type == 0x0800) {
        if (n < 20 || (p[0] >> 4) != 4)
            return invalid();
        const unsigned header = (p[0] & 15) * 4;
        const unsigned length = read16(p + 2);
        if (header < 20 || n < header || length < header)
            return invalid();
        info.srcIp = address(AF_INET, p + 12);
        info.dstIp = address(AF_INET, p + 16);
        info.category = ProtocolCategory::OtherIp;
        if (read16(p + 6) & 0x1fff)
            return info;
        protocol = p[9];
        n = std::min<std::size_t>(n, length) - header;
        p += header;
    } else if (type == 0x86dd) {
        if (n < 40 || (p[0] >> 4) != 6)
            return invalid();
        info.srcIp = address(AF_INET6, p + 8);
        info.dstIp = address(AF_INET6, p + 24);
        info.category = ProtocolCategory::OtherIp;
        protocol = p[6];
        n = std::min<std::size_t>(n - 40, read16(p + 4));
        p += 40;
    } else {
        return info;
    }

    if (protocol == 6) {
        if (n < 20 || (p[12] >> 4) < 5 || n < unsigned(p[12] >> 4) * 4)
            return invalid();
        info.category = ProtocolCategory::Tcp;
    } else if (protocol == 17) {
        if (n < 8 || read16(p + 4) < 8)
            return invalid();
        info.category = ProtocolCategory::Udp;
    } else if (protocol == (type == 0x0800 ? 1 : 58)) {
        if (n < 8)
            return invalid();
        info.category = ProtocolCategory::Icmp;
    }
    return info;
}

}
