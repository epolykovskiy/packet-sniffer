#pragma once

#include "sniffer/packet_info.h"
#include <atomic>
#include <mutex>
#include <optional>
#include <pcap.h>
#include <vector>

namespace sniffer {

struct DeviceInfo {
    std::string name;
    std::string description;
};

struct CaptureBatch {
    bool started = false;
    bool finished = false;
    std::string error;
    std::vector<PacketInfo> packets;
    std::uint64_t dropped = 0;
    std::optional<unsigned> kernelDrops;
};

class CaptureWorker {
public:
    std::vector<DeviceInfo> listDevices() const;
    void run(const std::string &device, const std::string &filter);
    void readSource(pcap_t *source, const std::string &filter, bool live);
    void prepare();
    void requestStop();
    CaptureBatch take();

private:
    void finish(std::string error);
    std::atomic<bool> stopRequested_{false};
    std::mutex mutex_;
    CaptureBatch batch_;
};

}
