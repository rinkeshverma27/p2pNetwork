#ifndef SECURITY_H
#define SECURITY_H

#include <string>
#include <vector>
#include <cstdint>

// Step 1: SHA1 on arbitrary byte buffers
void sha1(const uint8_t* data, size_t len, uint8_t output[20]);
std::string sha1_sum(const uint8_t* data, size_t len);

// Step 2: HMAC-SHA1
void hmac_sha1(const uint8_t* key, size_t key_len, const uint8_t* msg, size_t msg_len, uint8_t output[20]);

// Step 3: PBKDF2-HMAC-SHA1
void pbkdf2_hmac_sha1(const std::string& password, const uint8_t salt[16], int iterations, uint8_t output[20]);

// Step 4: CSPRNG using /dev/urandom
void generate_random_bytes(uint8_t* buffer, size_t len);

// Step 7: Constant-time comparison
bool constant_time_compare(const uint8_t* a, const uint8_t* b, size_t len);

// Hex helpers
std::string bytes_to_hex(const uint8_t* data, size_t len);
void hex_to_bytes(const std::string& hex, uint8_t* output, size_t len);

#endif // SECURITY_H
