#pragma once

#include "sniffer/capture_controller.h"
#include "sniffer/packet_table_model.h"

#include <QMainWindow>
#include <QString>

class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableView;

namespace sniffer {

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);

    void showError(const QString &message);

public slots:
    void startClicked();
    void stopClicked();

private slots:
    void refreshDevices();
    void updateState(CaptureState state);

private:
    CaptureController controller_;
    PacketTableModel model_;
    QComboBox *deviceCombo_ = nullptr;
    QPushButton *refreshButton_ = nullptr;
    QLineEdit *filterEdit_ = nullptr;
    QPushButton *startButton_ = nullptr;
    QPushButton *stopButton_ = nullptr;
    QTableView *tableView_ = nullptr;
    QLabel *stateLabel_ = nullptr;
};

}
