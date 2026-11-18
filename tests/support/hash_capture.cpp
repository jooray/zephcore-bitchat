#include <mesh/Utils.h>
#include "hash_capture.h"
#include "sha256_reference.h"
#include <stdexcept>

namespace test_support {
std::vector<uint8_t> hash_input;
size_t hash_output_size = 0;
}

// Tests inspect Packet's hash preimage, NOT SHA-256 correctness. Deterministic
// marker output must never be mistaken for a digest or used in firmware builds.
// A test that needs a real digest sets use_reference_sha256 (sha256_reference.h).
void mesh::Utils::sha256(uint8_t *hash, size_t size, const uint8_t *msg, int len)
{
    if (test_support::use_reference_sha256) {
        if (len < 0 || size > 32) throw std::runtime_error("unexpected hash call");
        uint8_t full[32];
        test_support::sha256Reference(full, msg, (size_t)len);
        memcpy(hash, full, size);
        return;
    }
    if (len < 0 || size != MAX_HASH_SIZE) throw std::runtime_error("unexpected hash call");
    test_support::hash_input.assign(msg, msg + len);
    test_support::hash_output_size = size;
    memset(hash, 0xA5, size);
}
