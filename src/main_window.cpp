#include "sniffer/main_window.h"

#include <QComboBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QStatusBar>
#include <QTableView>
#include <QVBoxLayout>
#include <QWidget>

namespace {

QString stateText(sniffer::CaptureState state) {
    switch (state) {
    case sniffer::CaptureState::Ready:
        return QStringLiteral("Готово");
    case sniffer::CaptureState::Starting:
        return QStringLiteral("Запуск");
    case sniffer::CaptureState::Capturing:
        return QStringLiteral("Захват");
    case sniffer::CaptureState::Stopping:
        return QStringLiteral("Остановка");
    case sniffer::CaptureState::Stopped:
        return QStringLiteral("Остановлено");
    case sniffer::CaptureState::Error:
        return QStringLiteral("Ошибка");
    }
    return {};
}

}

namespace sniffer {

MainWindow::MainWindow(QWidget *parent) : QMainWindow(parent) {
    setWindowTitle(QStringLiteral("Сетевой сниффер пакетов"));
    resize(900, 600);

    auto *central = new QWidget(this);
    auto *layout = new QVBoxLayout(central);

    auto *deviceRow = new QHBoxLayout;
    deviceRow->addWidget(new QLabel(QStringLiteral("Интерфейс:"), central));
    deviceCombo_ = new QComboBox(central);
    deviceRow->addWidget(deviceCombo_, 1);
    refreshButton_ = new QPushButton(QStringLiteral("Обновить"), central);
    deviceRow->addWidget(refreshButton_);
    layout->addLayout(deviceRow);

    auto *filterRow = new QHBoxLayout;
    filterRow->addWidget(new QLabel(QStringLiteral("Фильтр BPF:"), central));
    filterEdit_ = new QLineEdit(central);
    filterEdit_->setPlaceholderText(QStringLiteral("например: tcp или host 192.168.1.10"));
    filterRow->addWidget(filterEdit_, 1);
    layout->addLayout(filterRow);

    auto *buttonRow = new QHBoxLayout;
    startButton_ = new QPushButton(QStringLiteral("Начать"), central);
    stopButton_ = new QPushButton(QStringLiteral("Остановить"), central);
    buttonRow->addWidget(startButton_);
    buttonRow->addWidget(stopButton_);
    buttonRow->addStretch();
    layout->addLayout(buttonRow);

    tableView_ = new QTableView(central);
    tableView_->setModel(&model_);
    layout->addWidget(tableView_, 1);

    setCentralWidget(central);

    stateLabel_ = new QLabel(this);
    statusBar()->addPermanentWidget(stateLabel_);

    connect(refreshButton_, &QPushButton::clicked, this, &MainWindow::refreshDevices);
    connect(startButton_, &QPushButton::clicked, this, &MainWindow::startClicked);
    connect(stopButton_, &QPushButton::clicked, this, &MainWindow::stopClicked);
    connect(&controller_, &CaptureController::stateChanged, this, &MainWindow::updateState);

    refreshDevices();
    updateState(controller_.state());
}

void MainWindow::showError(const QString &message) {
    statusBar()->showMessage(message);
}

void MainWindow::startClicked() {
    controller_.start(deviceCombo_->currentText().toStdString(), filterEdit_->text().toStdString());
}

void MainWindow::stopClicked() {
    controller_.stop();
}

void MainWindow::refreshDevices() {
    deviceCombo_->clear();
    const std::vector<DeviceInfo> devices = controller_.listDevices();
    for (const DeviceInfo &device : devices) {
        deviceCombo_->addItem(QString::fromStdString(device.name));
        deviceCombo_->setItemData(deviceCombo_->count() - 1,
                                  QString::fromStdString(device.description), Qt::ToolTipRole);
    }
    if (devices.empty()) {
        showError(QStringLiteral("Сетевые интерфейсы не найдены"));
    }
    updateState(controller_.state());
}

void MainWindow::updateState(CaptureState state) {
    stateLabel_->setText(QStringLiteral("Состояние: ") + stateText(state));
    const bool capturing = state == CaptureState::Capturing;
    deviceCombo_->setEnabled(!capturing);
    refreshButton_->setEnabled(!capturing);
    filterEdit_->setEnabled(!capturing);
    startButton_->setEnabled(!capturing && deviceCombo_->count() > 0);
    stopButton_->setEnabled(capturing);
}

}
