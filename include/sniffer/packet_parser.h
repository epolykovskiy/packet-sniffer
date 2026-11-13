#pragma once

#include "sniffer/packet_info.h"

#include <cstdint>
#include <set>
#include <vector>

namespace sniffer {

class PacketParser {
public:
    PacketInfo parse(const std::vector<std::uint8_t> &raw) const;
    bool supports(int linkType) const;

private:
    std::set<int> supportedLinks_;
};

}
