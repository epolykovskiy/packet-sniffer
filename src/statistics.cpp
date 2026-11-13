#include "sniffer/statistics.h"

namespace sniffer {

void Statistics::update(const PacketInfo &) {
}

StatisticsSnapshot Statistics::snapshot() const {
    return StatisticsSnapshot{};
}

void Statistics::reset() {
}

}
