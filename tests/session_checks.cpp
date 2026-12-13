#include <unistd.h>
#include "sniffer/main_window.h"
#include "sniffer/packet_parser.h"

#include <QApplication>
#include <QEventLoop>
#include <QPushButton>
#include <QTableView>
#include <QTableWidget>
#include <cstdio>
#include <iostream>
#include <stdexcept>

namespace sniffer {
using Frame = std::vector<std::uint8_t>;

void check(bool condition, const char *description) {
    if (!condition)
        throw std::runtime_error(description);
}

Frame ipv4(unsigned protocol) {
    Frame frame(54);
    frame[12] = 8;
    frame[14] = 0x45;
    frame[17] = 40;
    frame[23] = protocol;
    frame[26] = frame[30] = 10;
    frame[29] = 1;
    frame[33] = 2;
    frame[protocol == 6 ? 46 : 39] = protocol == 6 ? 0x50 : 20;
    return frame;
}

Frame ipv6() {
    Frame frame(62);
    frame[12] = 0x86;
    frame[13] = 0xdd;
    frame[14] = 0x60;
    frame[19] = 8;
    frame[20] = 58;
    frame[37] = 1;
    frame[53] = 2;
    return frame;
}

pcap_t *sample(int copies = 1) {
    FILE *file = std::tmpfile();
    check(file, "tmpfile");
    auto *dead = pcap_open_dead(DLT_EN10MB, 65535);
    auto *writer = pcap_dump_fopen(dead, file);
    check(writer, "pcap_dump_fopen");
    auto write = [&](const Frame &frame, unsigned length) {
        pcap_pkthdr header{};
        header.ts.tv_sec = 10;
        header.caplen = frame.size();
        header.len = length;
        pcap_dump(reinterpret_cast<u_char *>(writer), &header, frame.data());
    };
    Frame arp(14);
    arp[12] = 8;
    arp[13] = 6;
    for (int i = 0; i < copies; ++i) {
        write(ipv4(6), 100);
        write(ipv4(17), 80);
        write(ipv6(), 120);
        write(arp, 60);
    }
    pcap_dump_flush(writer);
    FILE *input = fdopen(dup(fileno(file)), "rb");
    check(input, "duplicate sample");
    pcap_dump_close(writer);
    pcap_close(dead);
    std::rewind(input);
    char error[PCAP_ERRBUF_SIZE]{};
    auto *source = pcap_fopen_offline(input, error);
    check(source, error);
    return source;
}

void parsing() {
    PacketParser parser;
    check(!parser.supports(-1), "unknown link");
    for (const auto &frame : {ipv4(6), ipv6()}) {
        for (std::size_t n = 0; n < frame.size(); ++n)
            check(parser.parse(DLT_EN10MB, frame.data(), n).parseError, "truncated frame");
    }
    auto fragment = ipv4(6);
    fragment[21] = 1;
    auto parsed = parser.parse(DLT_EN10MB, fragment.data(), fragment.size());
    check(parsed.category == ProtocolCategory::OtherIp && parsed.srcIp == "10.0.0.1", "fragment");
    auto tcp = ipv4(6);
    tcp.insert(tcp.begin() + 12, {0x81, 0, 0, 1});
    check(parser.parse(DLT_EN10MB, tcp.data(), tcp.size()).category == ProtocolCategory::Tcp,
          "tagged frame");
}

void session() {
    CaptureWorker worker;
    worker.readSource(sample(), "", false);
    auto batch = worker.take();
    check(batch.started && batch.finished && batch.packets.size() == 4, "capture");
    Statistics stats;
    for (const auto &packet : batch.packets)
        stats.update(packet);
    const auto &s = stats.snapshot();
    check(s.total.packets == 4 && s.total.bytes == 360, "total");
    check(s.protocols[0].bytes == 100 && s.protocols[1].bytes == 80 &&
          s.protocols[2].bytes == 120 && s.protocols[3].bytes == 0 &&
          s.protocols[4].bytes == 60, "protocol totals");
    check(s.addresses.at("10.0.0.1").sent.bytes == 180 &&
          s.addresses.at("10.0.0.2").received.packets == 2 &&
          s.addresses.at("::1").sent.bytes == 120, "addresses");
    check(batch.packets[0].caplen == 54 && batch.packets[0].len == 100, "lengths");
    stats.reset();
    check(!s.total.packets && s.addresses.empty(), "reset");

    worker.readSource(sample(), "tcp and (", false);
    auto bad = worker.take();
    check(!bad.started && bad.finished && !bad.error.empty(), "bad filter");
    worker.readSource(sample(), "tcp", false);
    auto filtered = worker.take();
    check(filtered.packets.size() == 1 && filtered.packets[0].category == ProtocolCategory::Tcp,
          "TCP filter");
    worker.readSource(sample(2501), "", false);
    auto full = worker.take();
    check(full.packets.size() == 10000 && full.dropped == 4, "queue limit");
    PacketTableModel model;
    model.append(full.packets);
    model.append(batch.packets);
    check(model.rowCount() == 10000 && model.index(0, 0).data().toInt() == 5 &&
          model.index(9999, 0).data().toInt() == 10004 && !worker.take().dropped, "table limit");
    model.clear();
    model.append(batch.packets);
    check(model.index(0, 0).data().toInt() == 1 && model.index(3, 2).data() == "-", "restart");

    worker.requestStop();
    worker.requestStop();
    worker.readSource(sample(), "", false);
    check(worker.take().packets.empty(), "stop");
    worker.prepare();
    worker.readSource(sample(), "", false);
    check(worker.take().packets.size() == 4, "reopen");
}

void showSample(MainWindow &window) {
    auto *controller = window.findChild<CaptureController *>();
    check(controller, "window controller");
    CaptureWorker worker;
    worker.readSource(sample(), "", false);
    auto batch = worker.take();
    controller->received(batch);
    auto *view = window.findChild<QTableView *>();
    check(view && view->model()->rowCount() == 4, "packet view");
    controller->received(batch);
    check(view->model()->rowCount() == 4, "clear on success");
}

void gui() {
    MainWindow window;
    showSample(window);
    window.show();
    QApplication::processEvents();
    check(window.findChildren<QTableWidget *>().size() == 2, "statistics views");
    auto &controller = *window.findChild<CaptureController *>();
    QEventLoop loop;
    QObject::connect(&controller, &CaptureController::failed, &loop, &QEventLoop::quit);
    controller.start("", "");
    QTimer::singleShot(2000, &loop, &QEventLoop::quit);
    loop.exec();
    check(controller.state() == CaptureState::Error, "empty interface");
    check(window.findChild<QTableView *>()->model()->rowCount() == 4, "keep on failure");
    controller.stop();
    controller.stop();
}
}

int main(int argc, char **argv) {
    QApplication app(argc, argv);
    std::cout << qVersion() << " " << pcap_lib_version() << std::endl;
    if (app.arguments().contains("--demo")) {
        sniffer::MainWindow window;
        sniffer::showSample(window);
        window.setWindowTitle("Контрольная выборка · 4 пакета, 360 байт");
        for (auto *button : window.findChildren<QPushButton *>())
            button->setEnabled(false);
        window.show();
        return app.exec();
    }
    sniffer::parsing();
    sniffer::session();
    sniffer::gui();
}
