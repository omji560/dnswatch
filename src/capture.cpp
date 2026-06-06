#include "capture.h"
#include "parser.h"
#include "utils.h"
#include <cstring>
#include <cerrno>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <arpa/inet.h>
#include <net/ethernet.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <unistd.h>

static constexpr int BUFFER_SIZE = 65536;
std::atomic<bool> Capture::s_running{false};

Capture::Capture(const std::string& interface, bool verbose)
    : m_interface(interface), m_verbose(verbose), m_raw_socket(-1) {}

Capture::~Capture() { if (m_raw_socket >= 0) close(m_raw_socket); }

bool Capture::open_socket() {
    m_raw_socket = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (m_raw_socket < 0) {
        utils::print_error("socket() failed: " + std::string(strerror(errno)) + " — run with sudo");
        return false;
    }
    return true;
}

bool Capture::bind_to_interface() {
    struct ifreq ifr; memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, m_interface.c_str(), IFNAMSIZ - 1);
    if (ioctl(m_raw_socket, SIOCGIFINDEX, &ifr) < 0) {
        utils::print_error("Interface '" + m_interface + "' not found. Check with: ip a");
        return false;
    }
    struct sockaddr_ll sll; memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = ifr.ifr_ifindex;
    sll.sll_protocol = htons(ETH_P_ALL);
    if (bind(m_raw_socket, (struct sockaddr*)&sll, sizeof(sll)) < 0) {
        utils::print_error("bind() failed: " + std::string(strerror(errno)));
        return false;
    }
    return true;
}

void Capture::process_packet(const uint8_t* buf, int len, PacketCallback& cb) {
    if (len < (int)(sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr))) return;
    auto* eth = reinterpret_cast<const struct ethhdr*>(buf);
    if (ntohs(eth->h_proto) != 0x0800) return;
    int eth_len = sizeof(struct ethhdr);
    auto* iph = reinterpret_cast<const struct iphdr*>(buf + eth_len);
    if (iph->protocol != IPPROTO_UDP) return;
    int ip_hdr_len = iph->ihl * 4;
    std::string src_ip = utils::ip_to_str((const uint8_t*)&iph->saddr);
    std::string dst_ip = utils::ip_to_str((const uint8_t*)&iph->daddr);
    int udp_offset = eth_len + ip_hdr_len;
    if (udp_offset + (int)sizeof(struct udphdr) > len) return;
    auto* udph = reinterpret_cast<const struct udphdr*>(buf + udp_offset);
    uint16_t src_port = ntohs(udph->source);
    uint16_t dst_port = ntohs(udph->dest);
    if (src_port != 53 && dst_port != 53) return;
    int dns_offset = udp_offset + sizeof(struct udphdr);
    int dns_len = len - dns_offset;
    if (dns_len < 12) return;
    auto pkt = Parser::parse(buf + dns_offset, dns_len, src_ip, dst_ip, src_port, dst_port);
    if (pkt.has_value()) cb(pkt.value());
}

void Capture::start(PacketCallback cb) {
    if (!open_socket()) return;
    if (!bind_to_interface()) { close(m_raw_socket); return; }
    s_running = true;
    uint8_t buffer[BUFFER_SIZE];
    while (s_running) {
        int bytes = recvfrom(m_raw_socket, buffer, BUFFER_SIZE, 0, nullptr, nullptr);
        if (bytes < 0) {
            if (!s_running || errno == EINTR) break;
            utils::print_error("recvfrom() error: " + std::string(strerror(errno)));
            break;
        }
        process_packet(buffer, bytes, cb);
    }
}

void Capture::stop() { s_running = false; }
