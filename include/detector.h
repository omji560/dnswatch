#pragma once
#include "types.h"
#include <unordered_map>
#include <deque>
#include <optional>

class Detector {
public:
    explicit Detector(double entropy_threshold = 3.5, int beacon_threshold = 10);
    std::optional<ThreatAlert> analyse(const DNSPacket& pkt);
private:
    double m_entropy_threshold;
    int m_beacon_threshold;
    std::unordered_map<std::string, std::deque<std::time_t>> m_query_times;
    double shannon_entropy(const std::string& s);
    std::string extract_subdomain(const std::string& fqdn);
    std::optional<ThreatAlert> check_tunneling(const DNSPacket& pkt, const std::string& domain);
    std::optional<ThreatAlert> check_beaconing(const DNSPacket& pkt, const std::string& domain);
};
