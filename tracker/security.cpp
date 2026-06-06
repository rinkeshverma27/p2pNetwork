#include "security.h"
#include <cstring>
#include <fstream>
#include <stdexcept>
#include <sstream>
#include <iomanip>
#include <cmath>
#include <cstdlib>

// Helper to perform left rotation
inline uint32_t rotl(uint32_t value, unsigned int shift) {
    return (value << shift) | (value >> (32 - shift));
}

// SHA1 internal transform
void sha1_transform(uint32_t state[5], const uint8_t buffer[64]) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)buffer[i * 4] << 24) |
               ((uint32_t)buffer[i * 4 + 1] << 16) |
               ((uint32_t)buffer[i * 4 + 2] << 8) |
               ((uint32_t)buffer[i * 4 + 3]);
    }
    for (int i = 16; i < 80; i++) {
        uint32_t val = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
        w[i] = rotl(val, 1);
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];

    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) {
            f = (b & c) | (~b & d);
            k = 0x5A827999;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDC;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6;
        }
        uint32_t temp = rotl(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = rotl(b, 30);
        b = a;
        a = temp;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
}

// Step 1: SHA1 on arbitrary byte buffers
void sha1(const uint8_t* data, size_t len, uint8_t output[20]) {
    uint32_t state[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
    size_t offset = 0;
    size_t remaining = len;

    while (remaining >= 64) {
        sha1_transform(state, data + offset);
        offset += 64;
        remaining -= 64;
    }

    uint8_t buffer[64];
    memcpy(buffer, data + offset, remaining);
    buffer[remaining] = 0x80;
    
    if (remaining < 56) {
        memset(buffer + remaining + 1, 0, 56 - remaining - 1);
    } else {
        memset(buffer + remaining + 1, 0, 64 - remaining - 1);
        sha1_transform(state, buffer);
        memset(buffer, 0, 56);
    }

    uint64_t bits = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) {
        buffer[56 + i] = (bits >> (56 - i * 8)) & 0xFF;
    }
    sha1_transform(state, buffer);

    for (int i = 0; i < 5; i++) {
        output[i * 4] = (state[i] >> 24) & 0xFF;
        output[i * 4 + 1] = (state[i] >> 16) & 0xFF;
        output[i * 4 + 2] = (state[i] >> 8) & 0xFF;
        output[i * 4 + 3] = state[i] & 0xFF;
    }
}

std::string sha1_sum(const uint8_t* data, size_t len) {
    uint8_t output[20];
    sha1(data, len, output);
    return bytes_to_hex(output, 20);
}

// Step 2: HMAC-SHA1
void hmac_sha1(const uint8_t* key, size_t key_len, const uint8_t* msg, size_t msg_len, uint8_t output[20]) {
    uint8_t k_ipad[64];
    uint8_t k_opad[64];
    uint8_t key_prepared[64];
    memset(key_prepared, 0, 64);

    if (key_len > 64) {
        sha1(key, key_len, key_prepared);
    } else {
        memcpy(key_prepared, key, key_len);
    }

    for (int i = 0; i < 64; i++) {
        k_ipad[i] = key_prepared[i] ^ 0x36;
        k_opad[i] = key_prepared[i] ^ 0x5C;
    }

    // Inner hash: SHA1(k_ipad || msg)
    size_t inner_len = 64 + msg_len;
    std::vector<uint8_t> inner_msg(inner_len);
    memcpy(inner_msg.data(), k_ipad, 64);
    if (msg_len > 0) {
        memcpy(inner_msg.data() + 64, msg, msg_len);
    }
    uint8_t inner_hash[20];
    sha1(inner_msg.data(), inner_len, inner_hash);

    // Outer hash: SHA1(k_opad || inner_hash)
    uint8_t outer_msg[64 + 20];
    memcpy(outer_msg, k_opad, 64);
    memcpy(outer_msg + 64, inner_hash, 20);
    sha1(outer_msg, 84, output);
}

// Step 3: PBKDF2-HMAC-SHA1
void pbkdf2_hmac_sha1(const std::string& password, const uint8_t salt[16], int iterations, uint8_t output[20]) {
    // S || INT(1) since we only need 20 bytes (one block of SHA1 output)
    uint8_t salt_and_int[20];
    memcpy(salt_and_int, salt, 16);
    salt_and_int[16] = 0;
    salt_and_int[17] = 0;
    salt_and_int[18] = 0;
    salt_and_int[19] = 1;

    uint8_t u[20];
    // U_1 = HMAC-SHA1(password, salt || INT(1))
    hmac_sha1((const uint8_t*)password.c_str(), password.length(), salt_and_int, 20, u);
    
    // output = U_1
    memcpy(output, u, 20);

    // U_2 to U_c
    for (int i = 2; i <= iterations; i++) {
        uint8_t u_next[20];
        hmac_sha1((const uint8_t*)password.c_str(), password.length(), u, 20, u_next);
        memcpy(u, u_next, 20);
        for (int j = 0; j < 20; j++) {
            output[j] ^= u[j];
        }
    }
}

// Step 4: CSPRNG using /dev/urandom
void generate_random_bytes(uint8_t* buffer, size_t len) {
    std::ifstream urandom("/dev/urandom", std::ios::binary);
    if (!urandom) {
        throw std::runtime_error("Failed to open /dev/urandom");
    }
    urandom.read((char*)buffer, len);
    if (!urandom.good()) {
        throw std::runtime_error("Failed to read random bytes from /dev/urandom");
    }
}

// Step 7: Constant-time comparison
bool constant_time_compare(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= a[i] ^ b[i];
    }
    return diff == 0;
}

// Hex helpers
std::string bytes_to_hex(const uint8_t* data, size_t len) {
    std::stringstream ss;
    ss << std::hex << std::setfill('0');
    for (size_t i = 0; i < len; i++) {
        ss << std::setw(2) << (int)data[i];
    }
    return ss.str();
}

void hex_to_bytes(const std::string& hex, uint8_t* output, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (i * 2 + 1 >= hex.length()) {
            output[i] = 0;
            continue;
        }
        std::string byteString = hex.substr(i * 2, 2);
        output[i] = (uint8_t)strtol(byteString.c_str(), NULL, 16);
    }
}
