#pragma once
#include "types.h"
#include <fstream>
#include <mutex>

class Logger {
public:
    explicit Logger(const std::string& path);
    ~Logger();
    void log_packet(const DNSPacket& pkt);
    void log_alert(const ThreatAlert& alert);
private:
    std::ofstream m_file;
    std::mutex m_mutex;
    bool m_first = true;
    std::string escape_json(const std::string& s);
    std::string rtype_str(DNSRecordType t);
};
