#pragma once

#include "sniffer/capture_controller.h"
#include "sniffer/packet_table_model.h"

#include <QMainWindow>
#include <QString>

namespace sniffer {

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);

    void showError(const QString &message);

public slots:
    void startClicked();
    void stopClicked();

private:
    CaptureController controller_;
    PacketTableModel model_;
};

}
