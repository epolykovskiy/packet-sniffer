#include "sniffer/statistics.h"

namespace sniffer {

void Statistics::update(const PacketInfo &info) {
    data_.total.add(info.len);
    data_.protocols.at(static_cast<std::size_t>(info.category)).add(info.len);
    if (!info.srcIp.empty())
        data_.addresses[info.srcIp].sent.add(info.len);
    if (!info.dstIp.empty())
        data_.addresses[info.dstIp].received.add(info.len);
}

const StatisticsSnapshot &Statistics::snapshot() const {
    return data_;
}

void Statistics::reset() {
    data_ = {};
}

}
