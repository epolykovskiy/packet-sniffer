#include "sniffer/packet_table_model.h"

#include <QString>

namespace sniffer {

PacketTableModel::PacketTableModel(QObject *parent) : QAbstractTableModel(parent) {
}

void PacketTableModel::append(const PacketInfo &) {
}

void PacketTableModel::clear() {
}

int PacketTableModel::rowCount(const QModelIndex &) const {
    return static_cast<int>(rows_.size());
}

int PacketTableModel::columnCount(const QModelIndex &) const {
    return 6;
}

QVariant PacketTableModel::data(const QModelIndex &, int) const {
    return {};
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
