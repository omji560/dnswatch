#include "utils.h"
#include <arpa/inet.h>
#include <cstring>
#include <sstream>
#include <iostream>
#include <ctime>

#define RESET "\033[0m"
#define GREEN "\033[32m"
#define RED   "\033[31m"
#define CYAN  "\033[36m"

namespace utils {

std::string ip_to_str(const uint8_t* ip) {
    char buf[INET_ADDRSTRLEN];
    uint32_t addr; memcpy(&addr, ip, 4);
    inet_ntop(AF_INET, &addr, buf, sizeof(buf));
    return std::string(buf);
}

std::string ipv6_to_str(const uint8_t* ip) {
    char buf[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, ip, buf, sizeof(buf));
    return std::string(buf);
}

std::string timestamp_str(std::time_t t) {
    char buf[32];
    struct tm* tm_info = localtime(&t);
    strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S", tm_info);
    return std::string(buf);
}

void print_info(const std::string& msg)  { std::cout << CYAN  << "[*] " << RESET << msg << "\n"; }
void print_alert(const std::string& msg) { std::cout << RED   << "[!] " << RESET << msg << "\n"; }
void print_error(const std::string& msg) { std::cerr << RED   << "[ERROR] " << RESET << msg << "\n"; }

}
