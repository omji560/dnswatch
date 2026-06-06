cmake_minimum_required(VERSION 3.16)
project(DNSWatch VERSION 1.0.0 LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
add_compile_options(-Wall -Wextra -O2)
set(SOURCES
    src/main.cpp src/capture.cpp src/parser.cpp
    src/logger.cpp src/detector.cpp src/blocklist.cpp src/utils.cpp)
add_executable(dnswatch ${SOURCES})
target_include_directories(dnswatch PRIVATE include)
target_link_libraries(dnswatch m)
