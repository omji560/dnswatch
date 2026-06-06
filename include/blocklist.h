#pragma once
#include <string>
#include <unordered_set>

class Blocklist {
public:
    explicit Blocklist(const std::string& path);
    bool is_blocked(const std::string& domain) const;
    size_t size() const { return m_domains.size(); }
private:
    std::unordered_set<std::string> m_domains;
    std::string to_lower(const std::string& s) const;
};
