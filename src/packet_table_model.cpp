#include "sniffer/packet_table_model.h"

#include <QString>
#include <QDateTime>

namespace sniffer {

PacketTableModel::PacketTableModel(QObject *parent) : QAbstractTableModel(parent) {
}

void PacketTableModel::append(const std::vector<PacketInfo> &packets) {
    if (packets.empty())
        return;
    const int count = std::min<int>(limit_, packets.size());
    const int remove = std::max(0, rowCount() + count - limit_);
    if (remove) {
        beginRemoveRows({}, 0, remove - 1);
        rows_.erase(rows_.begin(), rows_.begin() + remove);
        offset_ += remove;
        endRemoveRows();
    }
    offset_ += packets.size() - count;
    beginInsertRows({}, rowCount(), rowCount() + count - 1);
    rows_.insert(rows_.end(), packets.end() - count, packets.end());
    endInsertRows();
}

void PacketTableModel::clear() {
    beginResetModel();
    rows_.clear();
    offset_ = 0;
    endResetModel();
}

int PacketTableModel::rowCount(const QModelIndex &parent) const {
    return parent.isValid() ? 0 : static_cast<int>(rows_.size());
}

int PacketTableModel::columnCount(const QModelIndex &parent) const {
    return parent.isValid() ? 0 : 6;
}

QVariant PacketTableModel::data(const QModelIndex &index, int role) const {
    if (!index.isValid() || index.row() >= rowCount() ||
        (role != Qt::DisplayRole && role != Qt::ToolTipRole))
        return {};
    const auto &packet = rows_[index.row()];
    using namespace std::chrono;
    static const QStringList names{"TCP", "UDP", "ICMP/ICMPv6", "Прочий IP", "Прочее"};
    switch (index.column()) {
    case 0:
        return QString::number(offset_ + index.row() + 1);
    case 1:
        return QDateTime::fromMSecsSinceEpoch(
                   duration_cast<milliseconds>(packet.timestamp.time_since_epoch()).count())
            .toString("HH:mm:ss.zzz");
    case 2:
        return packet.srcIp.empty() ? "-" : QString::fromStdString(packet.srcIp);
    case 3:
        return packet.dstIp.empty() ? "-" : QString::fromStdString(packet.dstIp);
    case 4:
        return names.at(static_cast<int>(packet.category));
    case 5:
        return packet.len;
    default:
        return {};
    }
}

QVariant PacketTableModel::headerData(int section, Qt::Orientation orientation, int role) const {
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole) {
        return {};
    }
    switch (section) {
    case 0:
        return QStringLiteral("№");
    case 1:
        return QStringLiteral("Время");
    case 2:
        return QStringLiteral("IP источника");
    case 3:
        return QStringLiteral("IP назначения");
    case 4:
        return QStringLiteral("Протокол");
    case 5:
        return QStringLiteral("Длина, байт");
    default:
        return {};
    }
}

}
