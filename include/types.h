#pragma once
#include <string>
#include <vector>
#include <cstdint>
#include <ctime>

enum class DNSRecordType : uint16_t {
    A=1, NS=2, CNAME=5, MX=15, TXT=16, AAAA=28, UNKNOWN=0
};

struct DNSQuestion {
    std::string qname;
    DNSRecordType qtype;
    uint16_t qclass;
};

struct DNSRecord {
    std::string name;
    DNSRecordType type;
    uint32_t ttl;
    std::string rdata;
};

struct DNSPacket {
    std::string src_ip, dst_ip;
    uint16_t src_port, dst_port;
    std::time_t timestamp;
    uint16_t transaction_id;
    bool is_response, is_authoritative, is_truncated;
    bool recursion_desired, recursion_available;
    uint8_t opcode, rcode;
    std::vector<DNSQuestion> questions;
    std::vector<DNSRecord> answers, authority, additional;
};

enum class ThreatType { DNS_TUNNELING, C2_BEACONING, BLOCKLIST_HIT, NONE };

struct ThreatAlert {
    ThreatType type;
    std::string description, src_ip, domain, severity;
    std::time_t timestamp;
};

struct Config {
    std::string interface      = "eth0";
    std::string log_file       = "logs/dnswatch.json";
    std::string blocklist_file = "blocklist/domains.txt";
    bool verbose               = false;
    int  beacon_threshold      = 10;
    double entropy_threshold   = 3.5;
};
