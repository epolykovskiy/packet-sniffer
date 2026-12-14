#include "sniffer/capture_controller.h"

namespace sniffer {

CaptureController::CaptureController(QObject *parent) : QObject(parent) {
    connect(&timer_, &QTimer::timeout, this, &CaptureController::poll);
}

CaptureController::~CaptureController() {
    worker_.requestStop();
    if (thread_.joinable())
        thread_.join();
}

void CaptureController::setState(CaptureState state) {
    state_ = state;
    emit stateChanged(state);
}

void CaptureController::start(const std::string &device, const std::string &filter) {
    if (thread_.joinable())
        return;
    worker_.prepare();
    try {
        thread_ = std::thread(&CaptureWorker::run, &worker_, device, filter);
    } catch (const std::system_error &error) {
        setState(CaptureState::Error);
        emit failed(QString::fromUtf8(error.what()));
        return;
    }
    setState(CaptureState::Starting);
    timer_.start(100);
}

void CaptureController::stop() {
    if (state_ == CaptureState::Capturing || state_ == CaptureState::Starting) {
        worker_.requestStop();
        setState(CaptureState::Stopping);
    }
}

void CaptureController::poll() {
    auto batch = worker_.take();
    if (batch.started && state_ == CaptureState::Starting)
        setState(CaptureState::Capturing);
    if (batch.started || !batch.packets.empty() || batch.dropped || batch.kernelDrops)
        emit received(batch);
    if (!batch.finished)
        return;
    timer_.stop();
    thread_.join();
    if (batch.error.empty()) {
        setState(CaptureState::Stopped);
    } else {
        setState(CaptureState::Error);
        emit failed(QString::fromStdString(batch.error));
    }
}

std::vector<DeviceInfo> CaptureController::listDevices() const {
    return worker_.listDevices();
}

CaptureState CaptureController::state() const {
    return state_;
}

}
