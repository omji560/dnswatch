#include "detector.h"
#include "utils.h"
#include <cmath>
#include <sstream>
#include <iomanip>

Detector::Detector(double entropy_threshold, int beacon_threshold)
    : m_entropy_threshold(entropy_threshold), m_beacon_threshold(beacon_threshold) {}

double Detector::shannon_entropy(const std::string& s) {
    if (s.empty()) return 0.0;
    int freq[256] = {};
    for (unsigned char c : s) freq[c]++;
    double e = 0.0, len = s.size();
    for (int i = 0; i < 256; ++i) {
        if (!freq[i]) continue;
        double p = freq[i] / len;
        e -= p * std::log2(p);
    }
    return e;
}

std::string Detector::extract_subdomain(const std::string& fqdn) {
    std::vector<std::string> labels;
    std::stringstream ss(fqdn); std::string label;
    while (std::getline(ss, label, '.')) labels.push_back(label);
    if (labels.size() <= 2) return "";
    std::string sub;
    for (size_t i = 0; i < labels.size() - 2; ++i) {
        if (!sub.empty()) sub += '.';
        sub += labels[i];
    }
    return sub;
}

std::optional<ThreatAlert> Detector::check_tunneling(const DNSPacket& pkt, const std::string& domain) {
    std::string sub = extract_subdomain(domain);
    if (sub.empty()) return std::nullopt;
    bool long_sub = sub.size() > 40;
    double entropy = shannon_entropy(sub);
    if (entropy >= m_entropy_threshold || long_sub) {
        ThreatAlert alert;
        alert.type = ThreatType::DNS_TUNNELING;
        alert.src_ip = pkt.src_ip; alert.domain = domain; alert.timestamp = pkt.timestamp;
        std::ostringstream desc;
        desc << "Possible DNS tunneling — subdomain: '" << sub
             << "' | entropy: " << std::fixed << std::setprecision(2) << entropy
             << " | length: " << sub.size();
        alert.description = desc.str();
        alert.severity = (entropy >= m_entropy_threshold + 0.5) ? "HIGH" : "MEDIUM";
        return alert;
    }
    return std::nullopt;
}

std::optional<ThreatAlert> Detector::check_beaconing(const DNSPacket& pkt, const std::string& domain) {
    std::time_t now = pkt.timestamp;
    auto& times = m_query_times[domain];
    times.push_back(now);
    while (!times.empty() && (now - times.front()) > 60) times.pop_front();
    if ((int)times.size() >= m_beacon_threshold) {
        ThreatAlert alert;
        alert.type = ThreatType::C2_BEACONING;
        alert.src_ip = pkt.src_ip; alert.domain = domain; alert.timestamp = pkt.timestamp;
        std::ostringstream desc;
        desc << "Possible C2 beaconing — " << times.size()
             << " queries to '" << domain << "' in last 60 seconds";
        alert.description = desc.str();
        alert.severity = "HIGH";
        return alert;
    }
    return std::nullopt;
}

std::optional<ThreatAlert> Detector::analyse(const DNSPacket& pkt) {
    if (pkt.is_response || pkt.questions.empty()) return std::nullopt;
    const std::string& domain = pkt.questions[0].qname;
    if (domain.empty()) return std::nullopt;
    auto tunnel = check_tunneling(pkt, domain);
    if (tunnel.has_value()) return tunnel;
    return check_beaconing(pkt, domain);
}
