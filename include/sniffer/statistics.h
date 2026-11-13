#pragma once

#include "sniffer/packet_info.h"

#include <cstdint>

namespace sniffer {

struct StatisticsSnapshot {
    std::uint64_t totalPackets = 0;
    std::uint64_t totalBytes = 0;
};

class Statistics {
public:
    void update(const PacketInfo &info);
    StatisticsSnapshot snapshot() const;
    void reset();

private:
    std::uint64_t totalPackets_ = 0;
    std::uint64_t totalBytes_ = 0;
};

}
