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

std::string trim(const std::string& s) {
    size_t start = s.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return "";
    size_t end = s.find_last_not_of(" \t\r\n");
    return s.substr(start, end - start + 1);
}

bool isCancel(const std::string& s) {
    std::string t = toLower(trim(s));
    return t == "0" || t == "back";
}

// Forward declaration
std::vector<User> loadUsers();

std::string readLine(const std::string& prompt) {
    std::cout << prompt;
    std::string line;
    if (!std::getline(std::cin, line)) {
        if (std::cin.eof()) return "";
        std::cin.clear();
        std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
        return "";
    }
    return line;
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

// ---------- Prompt functions ----------

// Prompt for username with validation and cancel support
// If checkExists is true, rejects usernames that already exist (registration).
// If checkExists is false, only validates format (login).
// Returns empty string on cancel/EOF, otherwise valid username
std::string promptUsername(const std::string& promptMsg, const std::vector<User>& users, bool checkExists) {
    while (true) {
        std::string input = readLine(promptMsg);
        if (input.empty() && std::cin.eof()) return "";
        std::string t = trim(input);
        if (isCancel(t)) return ""; // cancel -> return empty to signal back to menu

        if (!isValidUsername(t)) {
            std::cout << "Invalid username. Must be 3-20 chars, letters, digits, underscore only.\n";
            continue;
        }
        if (checkExists && usernameExists(users, t)) {
            std::cout << "Username already taken.\n";
            continue;
        }
        return t; // valid
    }
}

// Prompt for new password with validation and cancel support
// Returns empty string on cancel/EOF, otherwise valid password
std::string promptNewPassword() {
    while (true) {
        std::string pw = readPassword("Password (or 0/back to cancel): ");
        if (pw.empty() && std::cin.eof()) return "";
        std::string t = trim(pw);
        if (isCancel(t)) return "";

        std::string reason;
        if (!isValidPassword(t, reason)) {
            std::cout << reason << "\n";
            continue;
        }
        return t;
    }
}

// Prompt for password confirmation, with option to re-enter password
// Returns pair(password, confirmed) where confirmed is true if matched, false if user wants to re-enter password
// Returns empty password on cancel/EOF
std::pair<std::string, bool> promptConfirmPassword(const std::string& password) {
    while (true) {
        std::string confirm = readPassword("Confirm password (or 0/back to re-enter password): ");
        if (confirm.empty() && std::cin.eof()) return {"", false};
        std::string t = trim(confirm);
        if (isCancel(t)) return {"", false}; // signal to re-enter password

        if (t != password) {
            std::cout << "Passwords do not match. Try again or type 0/back to re-enter password.\n";
            continue;
        }
        return {t, true};
    }
}

// Prompt for login password with attempts tracking
// Returns empty string on cancel/EOF or lockout, otherwise password if success
std::string promptLoginPassword(int maxAttempts, int& attempt) {
    while (attempt < maxAttempts) {
        std::cout << "Attempt " << (attempt + 1) << " of " << maxAttempts << "\n";
        std::string pw = readPassword("Password (or 0/back to cancel): ");
        if (pw.empty() && std::cin.eof()) return "";
        std::string t = trim(pw);
        if (isCancel(t)) return ""; // cancel login

        return t; // return password to verify
    }
    return ""; // lockout
}

// ---------- Data loading ----------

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

// ---------- Registration flow ----------

bool doRegister() {
    std::cout << "\n=== Registration ===\n";
    std::cout << "Type 0 or 'back' at any prompt to return to the main menu.\n";

    auto users = loadUsers();

    // Username
    std::string username = promptUsername("Username (3-20 chars, letters/digits/underscore): ", users, true);
    if (username.empty()) return true; // cancelled

    // Password
    std::string password = promptNewPassword();
    if (password.empty()) return true; // cancelled

    // Confirm password - allow re-entering password on mismatch
    while (true) {
        auto result = promptConfirmPassword(password);
        if (result.first.empty()) {
            // User cancelled or wants to re-enter password
            password = promptNewPassword();
            if (password.empty()) return true; // cancelled
            continue;
        }
        // Matched
        break;
    }

    // Save user
    std::string salt = generateSalt();
    std::string hash = hashPassword(password, salt, ITERATIONS);
    User u; u.username = username; u.salt = salt; u.hash = hash;
    saveUser(u);
    std::cout << "Registration successful.\n";
    return true;
}

// ---------- Login flow ----------

bool doLogin() {
    std::cout << "\n=== Login ===\n";
    std::cout << "Type 0 or 'back' at the username prompt to return to the main menu.\n";

    // Username - asked once
    auto users = loadUsers();
    std::string username = promptUsername("Username: ", users, false);
    if (username.empty()) return true; // cancelled

    // Find user record
    const User* foundUser = nullptr;
    for (const auto& u : users) {
        if (toLower(u.username) == toLower(username)) {
            foundUser = &u;
            break;
        }
    }
    if (!foundUser) {
        // User doesn't exist - but we don't reveal this
        // Just proceed to password prompt with 3 attempts
    }

    // Password with up to 3 attempts
    const int MAX_ATTEMPTS = 3;
    int attempt = 0;

    while (attempt < MAX_ATTEMPTS) {
        std::string password = promptLoginPassword(MAX_ATTEMPTS, attempt);
        if (password.empty()) {
            if (std::cin.eof()) return false;
            std::cout << "Login cancelled.\n";
            return true; // cancelled
        }

        // Verify
        bool ok = false;
        if (foundUser) {
            std::string h = hashPassword(password, foundUser->salt, ITERATIONS);
            if (constantTimeEquals(h, foundUser->hash)) ok = true;
        }

        if (ok) {
            std::cout << "Login successful. Welcome, " << username << "!\n";
            return true;
        }

        std::cout << "Invalid username or password.\n";
        attempt++;
    }

    std::cout << "Too many failed attempts. Goodbye.\n";
    return false; // lockout -> exit program
}

// ---------- Self-test ----------

bool selfTest() {
    bool ok = true;
    if (SHA256::hash("") != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") ok = false;
    if (SHA256::hash("abc") != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") ok = false;
    if (SHA256::hash("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") !=
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") ok = false;
    std::cout << (ok ? "PASS" : "FAIL") << "\n";
    return ok;
}

// ---------- Main ----------

int main(int argc, char* argv[]) {
    if (argc > 1 && std::string(argv[1]) == "--selftest") {
        return selfTest() ? 0 : 1;
    }

    // ensure db exists
    std::ifstream check(DB);
    if (!check) { std::ofstream create(DB); }

    while (true) {
        std::cout << "\n=== Main Menu ===\n";
        std::cout << "1) Register   (or type 'register')\n";
        std::cout << "2) Login      (or type 'login')\n";
        std::cout << "3) Exit       (or type 'exit')\n";
        std::cout << "Choice: ";

        std::string choice = readLine("");
        if (choice.empty() && std::cin.eof()) {
            std::cout << "\nGoodbye.\n";
            break;
        }
        std::string t = toLower(trim(choice));

        bool proceed = true;
        if (t == "1" || t == "register") {
            proceed = doRegister();
        } else if (t == "2" || t == "login") {
            proceed = doLogin();
        } else if (t == "3" || t == "exit" || t == "0" || t == "back") {
            std::cout << "Goodbye.\n";
            break;
        } else {
            std::cout << "Invalid choice. Please enter 1, 2, or 3 (or 'register', 'login', 'exit').\n";
            continue;
        }

        if (!proceed) break; // lockout or EOF
    }
    return 0;
}