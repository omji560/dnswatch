// Build: g++ -std=c++17 -I../include test_detector.cpp ../src/detector.cpp ../src/utils.cpp -lm -o test_detector && ./test_detector

#include <iostream>
#include "detector.h"
#include "utils.h"

#define GREEN "\033[32m"
#define RED   "\033[31m"
#define YELLOW "\033[33m"
#define RESET "\033[0m"

int passed=0, failed=0;

void check(const std::string& name, bool ok) {
    if (ok) { std::cout<<GREEN<<"  [PASS] "<<RESET<<name<<"\n"; passed++; }
    else     { std::cout<<RED  <<"  [FAIL] "<<RESET<<name<<"\n"; failed++; }
}

DNSPacket make_pkt(const std::string& domain, bool resp=false) {
    DNSPacket p; p.src_ip="192.168.1.100"; p.dst_ip="8.8.8.8";
    p.src_port=54321; p.dst_port=53; p.timestamp=std::time(nullptr);
    p.is_response=resp; p.transaction_id=0x1234;
    DNSQuestion q; q.qname=domain; q.qtype=DNSRecordType::A; q.qclass=1;
    p.questions.push_back(q); return p;
}

int main() {
    std::cout<<"\n"<<YELLOW
             <<"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
             <<"  DNSWatch — Unit Tests\n"
             <<"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"<<RESET;

    std::cout<<"\n[1] Normal domains — no alert:\n";
    { Detector d(3.5,10);
      check("google.com",    !d.analyse(make_pkt("google.com")).has_value());
      check("github.com",    !d.analyse(make_pkt("github.com")).has_value());
      check("youtube.com",   !d.analyse(make_pkt("youtube.com")).has_value()); }

    std::cout<<"\n[2] DNS tunneling detection:\n";
    { Detector d(3.5,100);
      check("high entropy subdomain",
            d.analyse(make_pkt("a1b2c3d4e5f6g7h8i9j0k1l2m3n4.evil.com")).has_value());
      check("long subdomain >40 chars",
            d.analyse(make_pkt("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.test.com")).has_value());
      check("ZXhh high entropy",
            d.analyse(make_pkt("ZXhhbXBsZXRleHRmb3J0ZXN0aW5nZW50cm9weQ.evil.com")).has_value()); }

    std::cout<<"\n[3] Responses ignored:\n";
    { Detector d(3.5,10);
      check("response not analysed",
            !d.analyse(make_pkt("a1b2c3d4e5f6g7h8i9j0.evil.com",true)).has_value()); }

    std::cout<<"\n[4] C2 beaconing detection:\n";
    { Detector d(3.5,5);
      std::optional<ThreatAlert> last;
      for (int i=0;i<6;++i) last=d.analyse(make_pkt("c2-server.com"));
      check("6 queries triggers C2_BEACONING",
            last.has_value() && last->type==ThreatType::C2_BEACONING); }

    std::cout<<"\n[5] Severity check:\n";
    { Detector d(3.5,100);
      auto r=d.analyse(make_pkt("ZXhhbXBsZXRleHRmb3J0ZXN0aW5nZW50cm9weQ.evil.com"));
      check("HIGH or MEDIUM severity set",
            r.has_value() && (r->severity=="HIGH"||r->severity=="MEDIUM")); }

    std::cout<<"\n"<<YELLOW
             <<"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
             <<"  Results: "<<GREEN<<passed<<" passed"<<RESET
             <<"  "<<(failed?RED:GREEN)<<failed<<" failed"<<RESET<<"\n"
             <<YELLOW<<"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"<<RESET<<"\n";
    return failed==0?0:1;
}
