#pragma once

#include "sniffer/packet_info.h"
#include <array>
#include <map>

namespace sniffer {

struct Traffic {
    std::uint64_t packets = 0;
    std::uint64_t bytes = 0;

    void add(std::uint32_t length) {
        ++packets;
        bytes += length;
    }
};

struct AddressTraffic {
    Traffic sent;
    Traffic received;
};

struct StatisticsSnapshot {
    Traffic total;
    std::array<Traffic, 5> protocols{};
    std::map<std::string, AddressTraffic> addresses;
};

class Statistics {
public:
    void update(const PacketInfo &info);
    const StatisticsSnapshot &snapshot() const;
    void reset();

private:
    StatisticsSnapshot data_;
};

}
