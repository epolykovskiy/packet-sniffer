#pragma once

#include "sniffer/capture_worker.h"
#include "sniffer/packet_info.h"

#include <QObject>
#include <QTimer>
#include <thread>
#include <string>

namespace sniffer {

enum class CaptureState { Ready, Starting, Capturing, Stopping, Stopped, Error };

class CaptureController : public QObject {
    Q_OBJECT

public:
    explicit CaptureController(QObject *parent = nullptr);

    ~CaptureController() override;
    void start(const std::string &device, const std::string &filter);
    void stop();


    std::vector<DeviceInfo> listDevices() const;

    CaptureState state() const;

signals:
    void received(const CaptureBatch &batch);
    void failed(const QString &message);
    void stateChanged(CaptureState state);

private:
    void poll();
    void setState(CaptureState state);
    QTimer timer_;
    std::thread thread_;
    CaptureState state_ = CaptureState::Ready;
    CaptureWorker worker_;
};

}
