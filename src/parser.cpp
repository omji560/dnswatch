#include "parser.h"
#include "utils.h"
#include <cstring>
#include <ctime>
#include <arpa/inet.h>

struct DNSHeader {
    uint16_t id, flags, qdcount, ancount, nscount, arcount;
};

std::optional<DNSPacket> Parser::parse(const uint8_t* buf, size_t len,
    const std::string& src_ip, const std::string& dst_ip, uint16_t src_port, uint16_t dst_port)
{
    if (len < 12) return std::nullopt;
    DNSPacket pkt;
    pkt.src_ip = src_ip; pkt.dst_ip = dst_ip;
    pkt.src_port = src_port; pkt.dst_port = dst_port;
    pkt.timestamp = std::time(nullptr);
    if (!parse_header(buf, len, pkt)) return std::nullopt;
    auto* h = reinterpret_cast<const DNSHeader*>(buf);
    size_t offset = 12;
    if (!parse_questions(buf, len, pkt, offset, ntohs(h->qdcount))) return std::nullopt;
    parse_records(buf, len, pkt.answers,    offset, ntohs(h->ancount));
    parse_records(buf, len, pkt.authority,  offset, ntohs(h->nscount));
    parse_records(buf, len, pkt.additional, offset, ntohs(h->arcount));
    return pkt;
}

bool Parser::parse_header(const uint8_t* buf, size_t len, DNSPacket& pkt) {
    if (len < 12) return false;
    auto* h = reinterpret_cast<const DNSHeader*>(buf);
    uint16_t flags = ntohs(h->flags);
    pkt.transaction_id      = ntohs(h->id);
    pkt.is_response         = (flags >> 15) & 1;
    pkt.opcode              = (flags >> 11) & 0xF;
    pkt.is_authoritative    = (flags >> 10) & 1;
    pkt.is_truncated        = (flags >>  9) & 1;
    pkt.recursion_desired   = (flags >>  8) & 1;
    pkt.recursion_available = (flags >>  7) & 1;
    pkt.rcode               =  flags        & 0xF;
    return true;
}

std::string Parser::parse_name(const uint8_t* buf, size_t buf_len, size_t& offset) {
    std::string name;
    bool jumped = false;
    size_t jump_offset = 0;
    int max_jumps = 10;
    while (offset < buf_len) {
        uint8_t label_len = buf[offset];
        if ((label_len & 0xC0) == 0xC0) {
            if (offset + 1 >= buf_len) break;
            uint16_t ptr = ((label_len & 0x3F) << 8) | buf[offset + 1];
            if (!jumped) jump_offset = offset + 2;
            offset = ptr; jumped = true;
            if (--max_jumps == 0) break;
            continue;
        }
        offset++;
        if (label_len == 0) break;
        if (!name.empty()) name += '.';
        if (offset + label_len > buf_len) break;
        name.append(reinterpret_cast<const char*>(buf + offset), label_len);
        offset += label_len;
    }
    if (jumped) offset = jump_offset;
    return name;
}

bool Parser::parse_questions(const uint8_t* buf, size_t len, DNSPacket& pkt, size_t& offset, uint16_t count) {
    for (uint16_t i = 0; i < count; ++i) {
        if (offset >= len) return false;
        DNSQuestion q;
        q.qname = parse_name(buf, len, offset);
        if (offset + 4 > len) return false;
        uint16_t qtype  = (buf[offset] << 8) | buf[offset+1]; offset += 2;
        uint16_t qclass = (buf[offset] << 8) | buf[offset+1]; offset += 2;
        q.qtype = to_record_type(qtype); q.qclass = qclass;
        pkt.questions.push_back(std::move(q));
    }
    return true;
}

bool Parser::parse_records(const uint8_t* buf, size_t len, std::vector<DNSRecord>& records, size_t& offset, uint16_t count) {
    for (uint16_t i = 0; i < count; ++i) {
        if (offset >= len) return false;
        DNSRecord rec;
        rec.name = parse_name(buf, len, offset);
        if (offset + 10 > len) return false;
        uint16_t rtype = (buf[offset]<<8)|buf[offset+1]; offset+=2; offset+=2;
        uint32_t ttl   = (buf[offset]<<24)|(buf[offset+1]<<16)|(buf[offset+2]<<8)|buf[offset+3]; offset+=4;
        uint16_t rdlen = (buf[offset]<<8)|buf[offset+1]; offset+=2;
        rec.type = to_record_type(rtype); rec.ttl = ttl;
        if (offset + rdlen > len) return false;
        if (rec.type == DNSRecordType::A && rdlen == 4)
            rec.rdata = utils::ip_to_str(buf + offset);
        else if (rec.type == DNSRecordType::AAAA && rdlen == 16)
            rec.rdata = utils::ipv6_to_str(buf + offset);
        else if (rec.type == DNSRecordType::CNAME || rec.type == DNSRecordType::NS) {
            size_t tmp = offset; rec.rdata = parse_name(buf, len, tmp);
        } else if (rec.type == DNSRecordType::TXT && rdlen > 0) {
            uint8_t tl = buf[offset];
            if (offset+1+tl <= len) rec.rdata = std::string((const char*)buf+offset+1, tl);
        } else if (rec.type == DNSRecordType::MX && rdlen >= 2) {
            size_t tmp = offset+2; rec.rdata = parse_name(buf, len, tmp);
        } else rec.rdata = "[" + std::to_string(rdlen) + " bytes]";
        offset += rdlen;
        records.push_back(std::move(rec));
    }
    return true;
}

DNSRecordType Parser::to_record_type(uint16_t t) {
    switch(t) {
        case 1: return DNSRecordType::A;   case 2: return DNSRecordType::NS;
        case 5: return DNSRecordType::CNAME; case 15: return DNSRecordType::MX;
        case 16: return DNSRecordType::TXT; case 28: return DNSRecordType::AAAA;
        default: return DNSRecordType::UNKNOWN;
    }
}
