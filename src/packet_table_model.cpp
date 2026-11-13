#include "sniffer/packet_table_model.h"

namespace sniffer {

PacketTableModel::PacketTableModel(QObject *parent) : QAbstractTableModel(parent) {
}

void PacketTableModel::append(const PacketInfo &) {
}

void PacketTableModel::clear() {
}

int PacketTableModel::rowCount(const QModelIndex &) const {
    return 0;
}

int PacketTableModel::columnCount(const QModelIndex &) const {
    return 0;
}

QVariant PacketTableModel::data(const QModelIndex &, int) const {
    return {};
}

QVariant PacketTableModel::headerData(int, Qt::Orientation, int) const {
    return {};
}

}
