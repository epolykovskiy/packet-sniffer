#include "sniffer/main_window.h"

namespace sniffer {

MainWindow::MainWindow(QWidget *parent) : QMainWindow(parent) {
    setWindowTitle(QStringLiteral("Сетевой сниффер пакетов"));
}

void MainWindow::showError(const QString &) {
}

void MainWindow::startClicked() {
}

void MainWindow::stopClicked() {
}

}
