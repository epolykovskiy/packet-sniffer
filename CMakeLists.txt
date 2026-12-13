cmake_minimum_required(VERSION 3.16)

project(packet-sniffer VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_AUTOMOC ON)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

find_package(Qt6 COMPONENTS Widgets REQUIRED)
find_package(Threads REQUIRED)
find_package(PCAP REQUIRED)

set(SNIFFER_CORE_SOURCES
    include/sniffer/packet_info.h
    include/sniffer/packet_parser.h
    include/sniffer/statistics.h
    src/packet_info.cpp
    src/packet_parser.cpp
    src/statistics.cpp
)

set(SNIFFER_SOURCES
    include/sniffer/capture_worker.h
    include/sniffer/capture_controller.h
    include/sniffer/packet_table_model.h
    include/sniffer/main_window.h
    src/capture_worker.cpp
    src/capture_controller.cpp
    src/packet_table_model.cpp
    src/main_window.cpp
)

add_library(sniffer_core STATIC ${SNIFFER_CORE_SOURCES})
add_library(sniffer::core ALIAS sniffer_core)

target_include_directories(sniffer_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(sniffer_core PRIVATE -Wall -Wextra)

add_executable(sniffer src/main.cpp ${SNIFFER_SOURCES})

target_compile_options(sniffer PRIVATE -Wall -Wextra)
target_link_libraries(sniffer PRIVATE sniffer::core Qt6::Widgets PCAP::PCAP Threads::Threads)
target_link_libraries(sniffer_core PUBLIC PCAP::PCAP)

include(CTest)
if(BUILD_TESTING)
    add_executable(session_checks tests/session_checks.cpp ${SNIFFER_SOURCES})
    target_compile_options(session_checks PRIVATE -Wall -Wextra)
    target_link_libraries(session_checks PRIVATE sniffer::core Qt6::Widgets Threads::Threads)
    add_test(NAME session_checks COMMAND session_checks)
    set_tests_properties(session_checks PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen" TIMEOUT 20)
endif()
