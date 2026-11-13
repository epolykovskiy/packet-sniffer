#include "sniffer/main_window.h"

#include <QApplication>

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    sniffer::MainWindow window;
    window.show();
    return app.exec();
}
