#pragma once

#include "sniffer/capture_worker.h"
#include "sniffer/packet_info.h"

#include <QObject>
#include <string>

namespace sniffer {

enum class CaptureState { Ready, Starting, Capturing, Stopping, Stopped, Error };

class CaptureController : public QObject {
    Q_OBJECT

public:
    explicit CaptureController(QObject *parent = nullptr);

    void start(const std::string &device, const std::string &filter);
    void stop();
    void handlePacket(const PacketInfo &packet);

    std::vector<DeviceInfo> listDevices() const;

    CaptureState state() const;

signals:
    void stateChanged(CaptureState state);

private:
    CaptureState state_ = CaptureState::Ready;
    CaptureWorker worker_;
};

}
