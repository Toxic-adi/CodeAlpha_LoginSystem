#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <algorithm>
#include <cctype>
#include <limits>
#include "auth.h"
#include "sha256.h"

#ifdef _WIN32
#include <conio.h>
#include <io.h>
#include <stdio.h>
#endif

static const int ITERATIONS = 10000;
static const std::string DB = "users.db";

std::string toLower(const std::string& s) {
    std::string r = s;
    for (char& c : r) c = (char)std::tolower((unsigned char)c);
    return r;
}

std::string readPassword(const std::string& prompt) {
    std::cout << prompt;
    std::string pw;
#ifdef _WIN32
    if (!_isatty(_fileno(stdin))) {
        std::getline(std::cin, pw);
        return pw;
    }
    char ch;
    while ((ch = (char)_getch()) != '\r' && ch != '\n') {
        if (ch == '\b') {
            if (!pw.empty()) { pw.pop_back(); std::cout << "\b \b"; }
        } else if (ch == 0 || ch == (char)224) {
            _getch(); // skip special key
        } else {
            pw.push_back(ch);
            std::cout << '*';
        }
    }
    std::cout << '\n';
#else
    std::getline(std::cin, pw);
#endif
    return pw;
}

void clearInput() {
    std::cin.clear();
    std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
}

bool isEof() {
    return std::cin.eof();
}

std::vector<User> loadUsers() {
    std::vector<User> users;
    std::ifstream in(DB);
    if (!in) return users;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        std::istringstream ss(line);
        std::string u, s, h;
        if (!std::getline(ss, u, ':')) continue;
        if (!std::getline(ss, s, ':')) continue;
        if (!std::getline(ss, h)) continue;
        if (u.empty() || s.empty() || h.empty()) continue;
        User usr; usr.username = u; usr.salt = s; usr.hash = h;
        users.push_back(usr);
    }
    return users;
}

void saveUser(const User& u) {
    std::ofstream out(DB, std::ios::app);
    out << u.username << ":" << u.salt << ":" << u.hash << "\n";
}

bool usernameExists(const std::vector<User>& users, const std::string& name) {
    for (const auto& u : users) {
        if (toLower(u.username) == toLower(name)) return true;
    }
    return false;
}

bool doRegister() {
    std::string username, password, confirm;
    std::cout << "Username: ";
    if (!std::getline(std::cin, username)) {
        if (std::cin.eof()) return false;
        clearInput(); return true;
    }
    if (!isValidUsername(username)) {
        std::cout << "Invalid username. Must be 3-20 chars, letters, digits, underscore only.\n";
        return true;
    }
    auto users = loadUsers();
    if (usernameExists(users, username)) {
        std::cout << "Username already taken.\n";
        return true;
    }
    password = readPassword("Password: ");
    std::string reason;
    if (!isValidPassword(password, reason)) { std::cout << reason << "\n"; return true; }
    confirm = readPassword("Confirm password: ");
    if (password != confirm) { std::cout << "Passwords do not match.\n"; return true; }
    std::string salt = generateSalt();
    std::string hash = hashPassword(password, salt, ITERATIONS);
    User u; u.username = username; u.salt = salt; u.hash = hash;
    saveUser(u);
    std::cout << "Registration successful.\n";
    return true;
}

bool doLogin() {
    int attempts = 0;
    while (attempts < 3) {
        std::string username, password;
        std::cout << "Username: ";
        if (!std::getline(std::cin, username)) {
            if (std::cin.eof()) return false;
            clearInput(); return true;
        }
        password = readPassword("Password: ");
        auto users = loadUsers();
        bool ok = false;
        for (const auto& u : users) {
            if (toLower(u.username) == toLower(username)) {
                std::string h = hashPassword(password, u.salt, ITERATIONS);
                if (constantTimeEquals(h, u.hash)) ok = true;
                break;
            }
        }
        if (ok) { std::cout << "Login successful. Welcome, " << username << "!\n"; return true; }
        std::cout << "Invalid username or password.\n";
        attempts++;
    }
    std::cout << "Too many failed attempts. Goodbye.\n";
    return false; // signal to exit
}

bool selfTest() {
    // known vectors
    bool ok = true;
    if (SHA256::hash("") != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") ok = false;
    if (SHA256::hash("abc") != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") ok = false;
    if (SHA256::hash("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") !=
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") ok = false;
    std::cout << (ok ? "PASS" : "FAIL") << "\n";
    return ok;
}

int main(int argc, char* argv[]) {
    if (argc > 1 && std::string(argv[1]) == "--selftest") {
        return selfTest() ? 0 : 1;
    }
    // ensure db exists
    std::ifstream check(DB);
    if (!check) { std::ofstream create(DB); }
    while (true) {
        std::cout << "\n1) Register\n2) Login\n3) Exit\nChoice: ";
        std::string choice;
        if (!std::getline(std::cin, choice)) {
            if (std::cin.eof()) { std::cout << "\nGoodbye.\n"; break; }
            clearInput();
            continue;
        }
        if (choice == "1") { if (!doRegister()) break; }
        else if (choice == "2") { if (!doLogin()) break; }
        else if (choice == "3") { std::cout << "Goodbye.\n"; break; }
        else std::cout << "Invalid choice. Please enter 1, 2, or 3.\n";
    }
    return 0;
}
