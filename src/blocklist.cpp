#include "blocklist.h"
#include "utils.h"
#include <fstream>
#include <algorithm>

Blocklist::Blocklist(const std::string& path) {
    std::ifstream file(path);
    if (!file.is_open()) { utils::print_info("No blocklist file found — running without blocklist"); return; }
    std::string line;
    while (std::getline(file, line)) {
        if (line.empty() || line[0]=='#') continue;
        while (!line.empty() && (line.back()=='\r'||line.back()==' ')) line.pop_back();
        if (!line.empty()) m_domains.insert(to_lower(line));
    }
}

bool Blocklist::is_blocked(const std::string& domain) const {
    std::string lower = to_lower(domain);
    if (m_domains.count(lower)) return true;
    size_t pos = 0;
    while ((pos = lower.find('.', pos)) != std::string::npos) {
        ++pos;
        if (m_domains.count(lower.substr(pos))) return true;
    }
    return false;
}

std::string Blocklist::to_lower(const std::string& s) const {
    std::string o = s;
    std::transform(o.begin(), o.end(), o.begin(), ::tolower);
    return o;
}
