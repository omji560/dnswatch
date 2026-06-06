#pragma once
#include "types.h"
#include <optional>

class Parser {
public:
    static std::optional<DNSPacket> parse(
        const uint8_t* buf, size_t len,
        const std::string& src_ip, const std::string& dst_ip,
        uint16_t src_port, uint16_t dst_port);
private:
    static bool parse_header(const uint8_t* buf, size_t len, DNSPacket& pkt);
    static bool parse_questions(const uint8_t* buf, size_t len, DNSPacket& pkt, size_t& offset, uint16_t count);
    static bool parse_records(const uint8_t* buf, size_t len, std::vector<DNSRecord>& records, size_t& offset, uint16_t count);
    static std::string parse_name(const uint8_t* buf, size_t buf_len, size_t& offset);
    static DNSRecordType to_record_type(uint16_t t);
};
