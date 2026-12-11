#include "sniffer/capture_worker.h"
#include "sniffer/packet_parser.h"
#include <memory>
#include <thread>
#include <utility>

namespace sniffer {

std::vector<DeviceInfo> CaptureWorker::listDevices() const {
    std::vector<DeviceInfo> devices;
    char error[PCAP_ERRBUF_SIZE];
    pcap_if_t *interfaces = nullptr;
    if (pcap_findalldevs(&interfaces, error) != 0) {
        return devices;
    }
    for (pcap_if_t *it = interfaces; it != nullptr; it = it->next) {
        DeviceInfo device;
        device.name = it->name;
        if (it->description != nullptr) {
            device.description = it->description;
        }
        devices.push_back(device);
    }
    pcap_freealldevs(interfaces);
    return devices;
}

void CaptureWorker::prepare() {
    stopRequested_ = false;
    std::lock_guard lock(mutex_);
    batch_ = {};
}

void CaptureWorker::requestStop() {
    stopRequested_ = true;
}

CaptureBatch CaptureWorker::take() {
    std::lock_guard lock(mutex_);
    return std::exchange(batch_, CaptureBatch{});
}

void CaptureWorker::finish(std::string error) {
    std::lock_guard lock(mutex_);
    batch_.error = std::move(error);
    batch_.finished = true;
}

void CaptureWorker::run(const std::string &device, const std::string &filter) {
    if (device.empty())
        return finish("Выберите интерфейс");
    char error[PCAP_ERRBUF_SIZE]{};
    auto *source = pcap_open_live(device.c_str(), 256, 0, 50, error);
    if (!source)
        return finish(std::string("Проверьте интерфейс и права доступа. ") + error);
    readSource(source, filter, true);
}

void CaptureWorker::readSource(pcap_t *source, const std::string &filter, bool live) {
    std::unique_ptr<pcap_t, decltype(&pcap_close)> handle(source, pcap_close);
    PacketParser parser;
    const int link = pcap_datalink(source);
    if (!parser.supports(link))
        return finish("Неподдерживаемый тип канального уровня " + std::to_string(link));
    if (!filter.empty()) {
        bpf_program program{};
        if (pcap_compile(source, &program, filter.c_str(), 1, PCAP_NETMASK_UNKNOWN) < 0)
            return finish(std::string("Ошибка фильтра BPF. ") + pcap_geterr(source));
        const int result = pcap_setfilter(source, &program);
        pcap_freecode(&program);
        if (result < 0)
            return finish(std::string("Не удалось применить фильтр. ") + pcap_geterr(source));
    }
    char error[PCAP_ERRBUF_SIZE]{};
    if (live && pcap_setnonblock(source, 1, error) < 0)
        return finish(std::string("Ошибка режима чтения. ") + error);
    {
        std::lock_guard lock(mutex_);
        batch_.started = true;
    }

    using namespace std::chrono;
    auto nextStats = steady_clock::now();
    auto sampleDrops = [&] {
        pcap_stat stats{};
        if (live && pcap_stats(source, &stats) == 0) {
            std::lock_guard lock(mutex_);
            batch_.kernelDrops = stats.ps_drop;
        }
    };
    std::string failure;
    while (!stopRequested_) {
        if (live && steady_clock::now() >= nextStats) {
            sampleDrops();
            nextStats = steady_clock::now() + milliseconds(500);
        }
        pcap_pkthdr *header = nullptr;
        const u_char *data = nullptr;
        int result = pcap_next_ex(source, &header, &data);
        if (result == 0) {
            std::this_thread::sleep_for(milliseconds(10));
            continue;
        }
        if (result < 0) {
            if (result != PCAP_ERROR_BREAK)
                failure = std::string("Ошибка чтения интерфейса. ") + pcap_geterr(source);
            break;
        }
        std::lock_guard lock(mutex_);
        if (batch_.packets.size() >= 10000) {
            ++batch_.dropped;
            continue;
        }
        auto packet = parser.parse(link, data, header->caplen);
        packet.timestamp = system_clock::from_time_t(header->ts.tv_sec) +
                           microseconds(header->ts.tv_usec);
        packet.len = header->len;
        batch_.packets.push_back(std::move(packet));
    }
    sampleDrops();
    handle.reset();
    finish(std::move(failure));
}

}
