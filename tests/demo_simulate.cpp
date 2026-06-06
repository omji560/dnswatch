// Demo — no root or network needed
// Build: g++ -std=c++17 -I../include demo_simulate.cpp ../src/detector.cpp ../src/logger.cpp ../src/utils.cpp ../src/blocklist.cpp -lm -o demo && ./demo

#include <iostream>
#include <thread>
#include <chrono>
#include "detector.h"
#include "logger.h"
#include "blocklist.h"
#include "utils.h"

#define GREEN "\033[32m" 
#define YELLOW "\033[33m"
#define RED "\033[31m"
#define BOLD "\033[1m"
#define RESET "\033[0m"

DNSPacket make_pkt(const std::string& domain, const std::string& src="192.168.1.5") {
    DNSPacket p;
    p.src_ip=src; p.dst_ip="8.8.8.8"; p.src_port=54321; p.dst_port=53;
    p.timestamp=std::time(nullptr); p.is_response=false; p.transaction_id=rand();
    DNSQuestion q; q.qname=domain; q.qtype=DNSRecordType::A; q.qclass=1;
    p.questions.push_back(q);
    return p;
}

void simulate(const std::string& domain, const std::string& src,
              Detector& det, Logger& log, Blocklist& bl) {
    auto pkt = make_pkt(domain, src);
    std::cout<<GREEN<<"[PKT] "<<RESET<<utils::timestamp_str(pkt.timestamp)
             <<"  "<<src<<" -> "<<domain<<"\n";
    log.log_packet(pkt);
    if (bl.is_blocked(domain)) {
        ThreatAlert a; a.type=ThreatType::BLOCKLIST_HIT;
        a.src_ip=src; a.domain=domain; a.severity="HIGH"; a.timestamp=pkt.timestamp;
        a.description="Query to known malicious domain: "+domain;
        log.log_alert(a);
        std::cout<<RED<<BOLD<<"[HIGH | BLOCKLIST HIT] "<<RESET<<RED<<src<<" queried "<<domain<<RESET<<"\n";
        return;
    }
    auto alert = det.analyse(pkt);
    if (alert) {
        log.log_alert(*alert);
        std::string color = alert->severity=="HIGH" ? RED : YELLOW;
        std::string atype = alert->type==ThreatType::DNS_TUNNELING ? "DNS TUNNELING" : "C2 BEACONING";
        std::cout<<color<<BOLD<<"["<<alert->severity<<" | "<<atype<<"] "<<RESET<<color<<alert->description<<RESET<<"\n";
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(60));
}

int main() {
    std::cout<<BOLD<<"\n"
      "  ██████╗ ███╗   ██╗███████╗██╗    ██╗ █████╗ ████████╗ ██████╗██╗  ██╗\n"
      "  DNS Traffic Analyzer & Exfiltration Detector  —  DEMO MODE\n\n"<<RESET;

    Detector  det(3.5, 8);
    Logger    log("../logs/demo_output.json");
    Blocklist bl("../blocklist/domains.txt");

    std::cout<<YELLOW<<"━━━ Normal traffic ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"<<RESET;
    for (auto& d:{"google.com","github.com","youtube.com","stackoverflow.com"})
        simulate(d,"192.168.1.10",det,log,bl);

    std::cout<<"\n"<<YELLOW<<"━━━ DNS tunneling attempt (high entropy subdomains) ━━━━━━━━━━━━━━━━━━━━━\n"<<RESET;
    simulate("a1b2c3d4e5f6g7h8.attacker.com",   "192.168.1.55",det,log,bl);
    simulate("ZXhhbXBsZXRleHQ2NTQ.exfil.net",   "192.168.1.55",det,log,bl);
    simulate("nksd82kxjq92nxk28slqp.tunnel.io", "192.168.1.55",det,log,bl);

    std::cout<<"\n"<<YELLOW<<"━━━ C2 beaconing (repeated queries to same domain) ━━━━━━━━━━━━━━━━━━━━━\n"<<RESET;
    for (int i=0;i<10;++i)
        simulate("update-check.c2server.net","192.168.1.88",det,log,bl);

    std::cout<<"\n"<<YELLOW<<"━━━ Blocklist hit ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"<<RESET;
    simulate("malware-test.example.com","192.168.1.99",det,log,bl);
    simulate("cobaltstrike.com",        "192.168.1.77",det,log,bl);

    std::cout<<"\n"<<GREEN<<BOLD
             <<"━━━ Demo complete — JSON log saved to logs/demo_output.json ━━━━━━━━━━━━━━━\n"<<RESET<<"\n";
    return 0;
}
