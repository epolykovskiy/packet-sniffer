#pragma once

#include "sniffer/packet_info.h"

#include <QAbstractTableModel>
#include <deque>
#include <vector>

namespace sniffer {

class PacketTableModel : public QAbstractTableModel {
    Q_OBJECT

public:
    explicit PacketTableModel(QObject *parent = nullptr);

    void append(const std::vector<PacketInfo> &packets);
    void clear();

    int rowCount(const QModelIndex &parent = QModelIndex()) const override;
    int columnCount(const QModelIndex &parent = QModelIndex()) const override;
    QVariant data(const QModelIndex &index, int role = Qt::DisplayRole) const override;
    QVariant headerData(int section, Qt::Orientation orientation,
                        int role = Qt::DisplayRole) const override;

private:
    std::deque<PacketInfo> rows_;
    std::uint64_t offset_ = 0;
    int limit_ = 10000;
};

}
