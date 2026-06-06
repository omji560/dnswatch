#pragma once
#include <string>
#include <cstdint>
#include <ctime>

namespace utils {
    std::string ip_to_str(const uint8_t* ip);
    std::string ipv6_to_str(const uint8_t* ip);
    std::string timestamp_str(std::time_t t);
    void print_info(const std::string& msg);
    void print_alert(const std::string& msg);
    void print_error(const std::string& msg);
}
