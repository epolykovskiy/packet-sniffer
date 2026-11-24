#include "sniffer/capture_worker.h"

namespace sniffer {

std::vector<DeviceInfo> CaptureWorker::listDevices() const {
    std::vector<DeviceInfo> devices;
    char error[PCAP_ERRBUF_SIZE];
    pcap_if_t *interfaces = nullptr;
    if (pcap_findalldevs(&interfaces, error) != 0) {
        return devices;
    }
    for (pcap_if_t *it = interfaces; it != nullptr; it = it->next) {
        DeviceInfo device;
        device.name = it->name;
        if (it->description != nullptr) {
            device.description = it->description;
        }
        devices.push_back(device);
    }
    pcap_freealldevs(interfaces);
    return devices;
}

void CaptureWorker::run(const std::string &, const std::string &) {
}

void CaptureWorker::requestStop() {
}

}
