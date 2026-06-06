#pragma once
#include "types.h"
#include <functional>
#include <atomic>

using PacketCallback = std::function<void(const DNSPacket&)>;

class Capture {
public:
    explicit Capture(const std::string& interface, bool verbose = false);
    ~Capture();
    void start(PacketCallback cb);
    static void stop();
private:
    std::string m_interface;
    bool m_verbose;
    int m_raw_socket;
    static std::atomic<bool> s_running;
    bool open_socket();
    bool bind_to_interface();
    void process_packet(const uint8_t* buf, int len, PacketCallback& cb);
};
