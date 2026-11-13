#pragma once

#include <chrono>
#include <cstdint>
#include <string>

namespace sniffer {

enum class ProtocolCategory { Tcp, Udp, Icmp, OtherIp, Other };

struct PacketInfo {
    std::chrono::system_clock::time_point timestamp;
    std::string srcIp;
    std::string dstIp;
    ProtocolCategory category = ProtocolCategory::Other;
    std::uint32_t len = 0;
    std::uint32_t caplen = 0;
    bool parseError = false;
};

}
