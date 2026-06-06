#include "logger.h"
#include "utils.h"

Logger::Logger(const std::string& path) {
    m_file.open(path, std::ios::out | std::ios::trunc);
    if (!m_file.is_open()) { utils::print_error("Cannot open log: " + path); return; }
    m_file << "[\n"; m_file.flush();
}
Logger::~Logger() { if (m_file.is_open()) { m_file << "\n]\n"; m_file.close(); } }

std::string Logger::escape_json(const std::string& s) {
    std::string o;
    for (char c : s) {
        if (c=='"') o+="\\\""; else if (c=='\\') o+="\\\\";
        else if (c=='\n') o+="\\n"; else o+=c;
    }
    return o;
}

std::string Logger::rtype_str(DNSRecordType t) {
    switch(t) {
        case DNSRecordType::A: return "A"; case DNSRecordType::AAAA: return "AAAA";
        case DNSRecordType::CNAME: return "CNAME"; case DNSRecordType::MX: return "MX";
        case DNSRecordType::TXT: return "TXT"; case DNSRecordType::NS: return "NS";
        default: return "UNKNOWN";
    }
}

void Logger::log_packet(const DNSPacket& pkt) {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!m_file.is_open()) return;
    if (!m_first) m_file << ",\n";
    m_first = false;
    m_file << "  {\n"
           << "    \"type\": \"packet\",\n"
           << "    \"timestamp\": \"" << utils::timestamp_str(pkt.timestamp) << "\",\n"
           << "    \"src_ip\": \"" << escape_json(pkt.src_ip) << "\",\n"
           << "    \"dst_ip\": \"" << escape_json(pkt.dst_ip) << "\",\n"
           << "    \"is_response\": " << (pkt.is_response?"true":"false") << ",\n"
           << "    \"questions\": [";
    for (size_t i=0;i<pkt.questions.size();++i) {
        if (i) m_file<<", ";
        m_file<<"{\"qname\":\""<<escape_json(pkt.questions[i].qname)
              <<"\",\"qtype\":\""<<rtype_str(pkt.questions[i].qtype)<<"\"}";
    }
    m_file << "],\n    \"answers\": [";
    for (size_t i=0;i<pkt.answers.size();++i) {
        if (i) m_file<<", ";
        m_file<<"{\"type\":\""<<rtype_str(pkt.answers[i].type)
              <<"\",\"rdata\":\""<<escape_json(pkt.answers[i].rdata)
              <<"\",\"ttl\":"<<pkt.answers[i].ttl<<"}";
    }
    m_file << "]\n  }"; m_file.flush();
}

void Logger::log_alert(const ThreatAlert& alert) {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!m_file.is_open()) return;
    std::string t;
    switch(alert.type) {
        case ThreatType::DNS_TUNNELING: t="DNS_TUNNELING"; break;
        case ThreatType::C2_BEACONING:  t="C2_BEACONING";  break;
        case ThreatType::BLOCKLIST_HIT: t="BLOCKLIST_HIT"; break;
        default: t="UNKNOWN";
    }
    if (!m_first) m_file << ",\n";
    m_first = false;
    m_file << "  {\n"
           << "    \"type\": \"alert\",\n"
           << "    \"alert_type\": \"" << t << "\",\n"
           << "    \"severity\": \"" << escape_json(alert.severity) << "\",\n"
           << "    \"timestamp\": \"" << utils::timestamp_str(alert.timestamp) << "\",\n"
           << "    \"src_ip\": \"" << escape_json(alert.src_ip) << "\",\n"
           << "    \"domain\": \"" << escape_json(alert.domain) << "\",\n"
           << "    \"description\": \"" << escape_json(alert.description) << "\"\n"
           << "  }"; m_file.flush();
}
