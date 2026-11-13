#include "sniffer/packet_parser.h"

namespace sniffer {

PacketInfo PacketParser::parse(const std::vector<std::uint8_t> &) const {
    return PacketInfo{};
}

bool PacketParser::supports(int) const {
    return false;
}

}
