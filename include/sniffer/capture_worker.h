#pragma once

#include <pcap.h>

#include <string>
#include <vector>

namespace sniffer {

struct DeviceInfo {
    std::string name;
    std::string description;
};

class CaptureWorker {
public:
    std::vector<DeviceInfo> listDevices() const;
    void run(const std::string &device, const std::string &filter);
    void requestStop();

private:
    pcap_t *handle_ = nullptr;
    bool stopRequested_ = false;
};

}
