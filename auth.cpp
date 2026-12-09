#include "auth.h"
#include "sha256.h"
#include <random>
#include <chrono>
#include <cctype>
#include <cstdio>

bool isValidUsername(const std::string& u) {
    if (u.size() < 3 || u.size() > 20) return false;
    for (char c : u) {
        if (!(std::isalnum((unsigned char)c) || c == '_')) return false;
    }
    return true;
}

bool isValidPassword(const std::string& p, std::string& reason) {
    if (p.size() < 8) { reason = "Password must be at least 8 characters."; return false; }
    bool up=false, low=false, dig=false, spec=false;
    for (char c : p) {
        if (std::isupper((unsigned char)c)) up = true;
        else if (std::islower((unsigned char)c)) low = true;
        else if (std::isdigit((unsigned char)c)) dig = true;
        else spec = true;
    }
    if (!up) { reason = "Password needs at least one uppercase letter."; return false; }
    if (!low) { reason = "Password needs at least one lowercase letter."; return false; }
    if (!dig) { reason = "Password needs at least one digit."; return false; }
    if (!spec) { reason = "Password needs at least one special character."; return false; }
    reason.clear();
    return true;
}

std::string generateSalt() {
    std::random_device rd;
    auto now = std::chrono::high_resolution_clock::now().time_since_epoch().count();
    std::mt19937 gen(rd() ^ (unsigned)now);
    std::uniform_int_distribution<int> dist(0, 255);
    std::string salt;
    for (int i = 0; i < 16; i++) {
        char buf[3];
        snprintf(buf, sizeof(buf), "%02x", dist(gen));
        salt += buf;
    }
    return salt;
}

std::string hashPassword(const std::string& password, const std::string& salt, int iterations) {
    std::string cur = salt + password;
    for (int i = 0; i < iterations; i++) {
        cur = SHA256::hash(cur);
    }
    return cur;
}

bool constantTimeEquals(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); i++) diff |= (unsigned char)(a[i] ^ b[i]);
    return diff == 0;
}

bool usernameExists(const std::vector<User>& users, const std::string& name) {
    std::string lowerName = name;
    for (char& c : lowerName) c = (char)std::tolower((unsigned char)c);
    for (const auto& u : users) {
        std::string lowerUser = u.username;
        for (char& c : lowerUser) c = (char)std::tolower((unsigned char)c);
        if (lowerUser == lowerName) return true;
    }
    return false;
}
