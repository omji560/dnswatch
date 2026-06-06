#include <iostream>
#include <csignal>
#include "types.h"
#include "capture.h"
#include "logger.h"
#include "detector.h"
#include "blocklist.h"
#include "utils.h"

void handle_signal(int) { std::cout<<"\n[DNSWatch] Stopping...\n"; Capture::stop(); }

void print_usage(const char* prog) {
    std::cout<<"\nDNSWatch — DNS Traffic Analyzer & Exfiltration Detector\n"
             <<"────────────────────────────────────────────────────────\n"
             <<"Usage: sudo "<<prog<<" [OPTIONS]\n\n"
             <<"  -i <interface>   Network interface (default: eth0)\n"
             <<"  -o <file>        JSON log file (default: logs/dnswatch.json)\n"
             <<"  -b <file>        Blocklist file\n"
             <<"  -e <float>       Entropy threshold (default: 3.5)\n"
             <<"  -t <int>         Beacon threshold queries/min (default: 10)\n"
             <<"  -v               Verbose mode\n"
             <<"  -h               Help\n\n"
             <<"Examples:\n"
             <<"  sudo ./dnswatch -i eth0 -v\n"
             <<"  sudo ./dnswatch -i wlan0 -o /tmp/dns.json -b blocklist/domains.txt\n\n";
}

Config parse_args(int argc, char* argv[]) {
    Config cfg;
    for (int i=1;i<argc;++i) {
        std::string a=argv[i];
        if      (a=="-i"&&i+1<argc) cfg.interface         =argv[++i];
        else if (a=="-o"&&i+1<argc) cfg.log_file          =argv[++i];
        else if (a=="-b"&&i+1<argc) cfg.blocklist_file    =argv[++i];
        else if (a=="-e"&&i+1<argc) cfg.entropy_threshold =std::stod(argv[++i]);
        else if (a=="-t"&&i+1<argc) cfg.beacon_threshold  =std::stoi(argv[++i]);
        else if (a=="-v")           cfg.verbose            =true;
        else if (a=="-h")           { print_usage(argv[0]); exit(0); }
        else { std::cerr<<"Unknown option: "<<a<<"\n"; exit(1); }
    }
    return cfg;
}

int main(int argc, char* argv[]) {
    Config cfg = parse_args(argc, argv);

    std::cout<<"\n"
      "  ██████╗ ███╗   ██╗███████╗██╗    ██╗ █████╗ ████████╗ ██████╗██╗  ██╗\n"
      "  ██╔══██╗████╗  ██║██╔════╝██║    ██║██╔══██╗╚══██╔══╝██╔════╝██║  ██║\n"
      "  ██║  ██║██╔██╗ ██║███████╗██║ █╗ ██║███████║   ██║   ██║     ███████║\n"
      "  ██║  ██║██║╚██╗██║╚════██║██║███╗██║██╔══██║   ██║   ██║     ██╔══██║\n"
      "  ██████╔╝██║ ╚████║███████║╚███╔███╔╝██║  ██║   ██║   ╚██████╗██║  ██║\n"
      "  ╚═════╝ ╚═╝  ╚═══╝╚══════╝ ╚══╝╚══╝ ╚═╝  ╚═╝  ╚═╝    ╚═════╝╚═╝  ╚═╝\n"
      "  DNS Traffic Analyzer & Exfiltration Detector  |  github.com/omji560\n\n";

    utils::print_info("Interface     : " + cfg.interface);
    utils::print_info("Log output    : " + cfg.log_file);
    utils::print_info("Blocklist     : " + cfg.blocklist_file);
    utils::print_info("Entropy thresh: " + std::to_string(cfg.entropy_threshold));
    utils::print_info("Beacon thresh : " + std::to_string(cfg.beacon_threshold) + " queries/min");
    std::cout<<"\n";

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    Logger    logger(cfg.log_file);
    Detector  detector(cfg.entropy_threshold, cfg.beacon_threshold);
    Blocklist blocklist(cfg.blocklist_file);

    utils::print_info("Blocklist loaded: " + std::to_string(blocklist.size()) + " domains");
    utils::print_info("Starting capture on " + cfg.interface + " ... (Ctrl+C to stop)\n");

    auto on_packet = [&](const DNSPacket& pkt) {
        logger.log_packet(pkt);
        if (cfg.verbose && !pkt.questions.empty())
            std::cout<<"[PKT] "<<utils::timestamp_str(pkt.timestamp)
                     <<"  "<<pkt.src_ip<<" -> "<<pkt.questions[0].qname<<"\n";
        for (auto& q : pkt.questions) {
            if (blocklist.is_blocked(q.qname)) {
                ThreatAlert a;
                a.type=ThreatType::BLOCKLIST_HIT; a.src_ip=pkt.src_ip;
                a.domain=q.qname; a.severity="HIGH"; a.timestamp=pkt.timestamp;
                a.description="Query to known malicious domain: "+q.qname;
                logger.log_alert(a);
                utils::print_alert("[BLOCKLIST HIT] "+pkt.src_ip+" queried "+q.qname);
            }
        }
        auto alert = detector.analyse(pkt);
        if (alert.has_value()) {
            logger.log_alert(alert.value());
            utils::print_alert("["+alert->severity+"] "+alert->description);
        }
    };

    Capture capture(cfg.interface, cfg.verbose);
    capture.start(on_packet);
    utils::print_info("Stopped. Log saved to: " + cfg.log_file);
    return 0;
}
