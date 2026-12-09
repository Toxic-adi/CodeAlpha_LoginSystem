#ifndef SHA256_H
#define SHA256_H

#include <string>
#include <vector>
#include <cstdint>

class SHA256 {
public:
    SHA256();
    void update(const uint8_t* data, size_t length);
    void update(const std::string& data);
    std::string finalize();
    static std::string hash(const std::string& data);

private:
    uint32_t state[8];
    uint32_t bitlen[2];
    uint8_t data[64];
    uint32_t datalen;

    void transform(const uint8_t* data);
};

#endif
