#pragma once

#include "sniffer/capture_controller.h"
#include "sniffer/packet_table_model.h"

#include "sniffer/statistics.h"
#include <QMainWindow>
#include <QString>

class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableView;
class QTableWidget;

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
    void display(const CaptureBatch &batch);
    Statistics statistics_;
    std::uint64_t dropped_ = 0;
    QString kernelDrops_ = "недоступно";
    std::map<std::string, int> addressRows_;
    QLabel *summary_;
    QTableWidget *addresses_;
    QTableWidget *protocols_;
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
