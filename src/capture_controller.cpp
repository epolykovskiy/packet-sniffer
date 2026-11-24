#include "sniffer/capture_controller.h"

namespace sniffer {

CaptureController::CaptureController(QObject *parent) : QObject(parent) {
}

void CaptureController::start(const std::string &device, const std::string &) {
    if (device.empty()) {
        state_ = CaptureState::Error;
    } else {
        state_ = CaptureState::Capturing;
    }
    emit stateChanged(state_);
}

void CaptureController::stop() {
    state_ = CaptureState::Stopped;
    emit stateChanged(state_);
}

void CaptureController::handlePacket(const PacketInfo &) {
}

std::vector<DeviceInfo> CaptureController::listDevices() const {
    return worker_.listDevices();
}

CaptureState CaptureController::state() const {
    return state_;
}

}
