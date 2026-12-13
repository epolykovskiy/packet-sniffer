#include "sniffer/main_window.h"

#include <QComboBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QStatusBar>
#include <QTableView>
#include <QHeaderView>
#include <QTableWidget>
#include <QTabWidget>
#include <QScrollBar>
#include <set>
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

MainWindow::MainWindow(QWidget *parent) : QMainWindow(parent), controller_(this) {
    setWindowTitle(QStringLiteral("Сетевой сниффер пакетов"));
    resize(1050, 650);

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
    tableView_->verticalHeader()->hide();
    tableView_->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    tableView_->setColumnWidth(0, 70);
    tableView_->setColumnWidth(1, 120);
    tableView_->setColumnWidth(2, 255);
    tableView_->setColumnWidth(3, 255);
    tableView_->setColumnWidth(4, 125);
    tableView_->setColumnWidth(5, 120);

    summary_ = new QLabel(central);
    summary_->setWordWrap(true);
    layout->addWidget(summary_);
    auto *tabs = new QTabWidget(central);
    tabs->addTab(tableView_, "Пакеты · последние 10 000");
    protocols_ = new QTableWidget(5, 3, tabs);
    protocols_->setHorizontalHeaderLabels({"Протокол", "Пакеты", "Байты"});
    QStringList names{"TCP", "UDP", "ICMP/ICMPv6", "Прочий IP", "Прочее"};
    for (int i = 0; i < names.size(); ++i)
        protocols_->setItem(i, 0, new QTableWidgetItem(names[i]));
    tabs->addTab(protocols_, "Протоколы");
    addresses_ = new QTableWidget(0, 5, tabs);
    addresses_->setHorizontalHeaderLabels({"IP-адрес", "Отправлено пакетов", "Отправлено байт",
                                          "Получено пакетов", "Получено байт"});
    tabs->addTab(addresses_, "IP-адреса");
    for (auto *table : {addresses_, protocols_}) {
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        table->verticalHeader()->hide();
    }
    layout->addWidget(tabs, 1);
    display({});

    setCentralWidget(central);

    stateLabel_ = new QLabel(this);
    statusBar()->addPermanentWidget(stateLabel_);

    connect(refreshButton_, &QPushButton::clicked, this, &MainWindow::refreshDevices);
    connect(startButton_, &QPushButton::clicked, this, &MainWindow::startClicked);
    connect(stopButton_, &QPushButton::clicked, this, &MainWindow::stopClicked);
    connect(&controller_, &CaptureController::stateChanged, this, &MainWindow::updateState);

    connect(&controller_, &CaptureController::received, this, &MainWindow::display);
    connect(&controller_, &CaptureController::failed, this, &MainWindow::showError);
    refreshDevices();
    updateState(controller_.state());
}

void MainWindow::showError(const QString &message) {
    statusBar()->showMessage(message);
}

void MainWindow::startClicked() {
    statusBar()->clearMessage();
    controller_.start(deviceCombo_->currentText().toStdString(), filterEdit_->text().trimmed().toStdString());
}

void MainWindow::stopClicked() {
    controller_.stop();
}

void MainWindow::refreshDevices() {
    statusBar()->clearMessage();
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
    const bool capturing = state == CaptureState::Capturing || state == CaptureState::Starting ||
                           state == CaptureState::Stopping;
    deviceCombo_->setEnabled(!capturing);
    refreshButton_->setEnabled(!capturing);
    filterEdit_->setEnabled(!capturing);
    startButton_->setEnabled(!capturing && deviceCombo_->count() > 0);
    stopButton_->setEnabled(capturing && state != CaptureState::Stopping);
}

void MainWindow::display(const CaptureBatch &batch) {
    if (batch.started) {
        model_.clear();
        statistics_.reset();
        addresses_->setRowCount(0);
        addressRows_.clear();
        dropped_ = 0;
        kernelDrops_ = "недоступно";
    }
    auto *scroll = tableView_->verticalScrollBar();
    const bool follow = scroll->value() == scroll->maximum();
    model_.append(batch.packets);
    if (follow && !batch.packets.empty())
        tableView_->scrollToBottom();

    dropped_ += batch.dropped;
    if (batch.kernelDrops)
        kernelDrops_ = QString::number(*batch.kernelDrops);
    std::set<std::string> changed;
    for (const auto &packet : batch.packets) {
        statistics_.update(packet);
        changed.insert(packet.srcIp);
        changed.insert(packet.dstIp);
    }
    changed.erase("");
    const auto &stats = statistics_.snapshot();
    summary_->setText(QString("Получено %1   ·   Обработано %2   ·   Байт обработано %3"
                              "\nПотери в очереди %4   ·   Потери libpcap %5")
                          .arg(stats.total.packets + dropped_).arg(stats.total.packets)
                          .arg(stats.total.bytes).arg(dropped_).arg(kernelDrops_));
    auto fill = [](QTableWidget *table, int row, int column, const Traffic &traffic) {
        for (auto value : {traffic.packets, traffic.bytes}) {
            if (!table->item(row, column))
                table->setItem(row, column, new QTableWidgetItem);
            table->item(row, column++)->setText(QString::number(value));
        }
    };
    for (int i = 0; i < protocols_->rowCount(); ++i)
        fill(protocols_, i, 1, stats.protocols[i]);
    for (const auto &ip : changed) {
        auto [it, added] = addressRows_.emplace(ip, addresses_->rowCount());
        int row = it->second;
        if (added) {
            addresses_->insertRow(row);
            addresses_->setItem(row, 0, new QTableWidgetItem(QString::fromStdString(ip)));
        }
        const auto &traffic = stats.addresses.at(ip);
        fill(addresses_, row, 1, traffic.sent);
        fill(addresses_, row, 3, traffic.received);
    }
}

}
