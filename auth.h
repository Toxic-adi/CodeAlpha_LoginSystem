#ifndef AUTH_H
#define AUTH_H

#include <string>
#include <vector>

struct User {
    std::string username;
    std::string salt;
    std::string hash;
};

bool isValidUsername(const std::string& u);
bool isValidPassword(const std::string& p, std::string& reason);
std::string generateSalt();
std::string hashPassword(const std::string& password, const std::string& salt, int iterations);
bool constantTimeEquals(const std::string& a, const std::string& b);
bool usernameExists(const std::vector<User>& users, const std::string& name);

#endif
