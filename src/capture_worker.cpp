#include "sniffer/capture_worker.h"

namespace sniffer {

std::vector<DeviceInfo> CaptureWorker::listDevices() const {
    return {};
}

void CaptureWorker::run(const std::string &, const std::string &) {
}

void CaptureWorker::requestStop() {
}

}
