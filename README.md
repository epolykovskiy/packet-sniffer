# Сетевой сниффер пакетов

Учебный проект по курсу ТИП: настольное приложение на C++ с интерфейсом Qt,
которое захватывает пакеты выбранного сетевого интерфейса через libpcap и
показывает адреса, протоколы и статистику трафика. Целевые ОС — Linux и macOS.

## Статус

Каркас этапа «Структура/CMake»: модули по SRS, сборка CMake, окно приложения.
Список сетевых интерфейсов — настоящий, через libpcap. Захват пакетов, разбор,
статистика и фильтр BPF пока заглушки: кнопки «Начать/Остановить» меняют только
состояние, таблица остаётся пустой. Их реализация — следующие этапы.

## Зависимости

- CMake ≥ 3.16;
- компилятор с поддержкой C++17 (g++ или clang);
- Qt 6 (Widgets);
- libpcap.

Linux (Debian/Ubuntu):

```bash
sudo apt install cmake g++ qt6-base-dev libpcap-dev
```

macOS:

```bash
brew install cmake qt libpcap
```

## Сборка и запуск

```bash
cmake -S . -B build
cmake --build build
cd build
./sniffer
```

Из корня репозитория приложение также запускается командой `./build/sniffer`.
Сборка out-of-source: все артефакты остаются в `build/`.

## Права на захват

Список интерфейсов доступен без особых прав. Для захвата пакетов (следующий
этап) нужны права на чтение сетевого трафика:

- Linux: запуск через `sudo` либо однократная настройка capability:
  `sudo setcap cap_net_raw,cap_net_admin+eip ./build/sniffer`;
- macOS: запуск через `sudo` либо доступ к устройствам BPF.

Само приложение привилегии не повышает.

## Структура репозитория

```
packet-sniffer/
├── CMakeLists.txt
├── cmake/             FindPCAP.cmake — поиск libpcap
├── include/sniffer/   заголовки модулей
├── src/               исходники модулей и main.cpp
└── docs/              SRS.md и UML-диаграммы в uml/
```

Статическая библиотека `sniffer_core` — PacketInfo, PacketParser, Statistics
(чистый C++17). Исполняемый файл `sniffer` — CaptureWorker, CaptureController,
PacketTableModel, MainWindow.

## Сторонние библиотеки

- Qt6 Widgets — графический интерфейс;
- libpcap — список интерфейсов и захват пакетов;
- Threads — потоки, захват вне GUI-потока.

## Документы

- [SRS](docs/SRS.md) — требования и критерии приёмки;
- [UML-диаграммы](docs/uml/) — вариантов использования, классов, последовательности;
- [CONTRIBUTING.md](CONTRIBUTING.md) — ветки, коммиты, слияния, стиль кода;
- [GLOSSARY.md](GLOSSARY.md) — термины предметной области.
