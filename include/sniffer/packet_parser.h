#pragma once

#include "sniffer/packet_info.h"
#include <cstddef>

namespace sniffer {

class PacketParser {
public:
    PacketInfo parse(int link, const std::uint8_t *data, std::size_t size) const;
    bool supports(int link) const;
};

}
