#pragma once
#include <cstddef>
#include <cstdint>
// FIPS 180-4 SHA-256 for host tests whose subject needs a real digest (the
// Bitchat peer ID and packet ID). Checked against the FIPS "abc" vector in
// UNIT-BITCHAT-001; never linked into firmware.
namespace test_support {
void sha256Reference(uint8_t out[32], const uint8_t *msg, size_t len);
// Default false: Utils::sha256 captures its input and returns marker bytes.
extern bool use_reference_sha256;
}
