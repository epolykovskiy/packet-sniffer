#include "sniffer/capture_controller.h"

namespace sniffer {

CaptureController::CaptureController(QObject *parent) : QObject(parent) {
}

void CaptureController::start(const std::string &, const std::string &) {
}

void CaptureController::stop() {
}

void CaptureController::handlePacket(const PacketInfo &) {
}

CaptureState CaptureController::state() const {
    return state_;
}

}
