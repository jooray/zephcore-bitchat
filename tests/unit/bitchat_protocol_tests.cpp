#include "test.h"
#include "sha256_reference.h"
#include <helpers/bitchat/BitchatProtocol.h>
#include <mesh/Identity.h>
#include <monocypher.h>
#include <cstring>
#include <string>
#include <vector>

// Expected values are computed independently of the code under test: golden
// bytes written out by hand from the Bitchat v1 layout, and digests, the
// Edwards-to-Montgomery map and deflate streams from Python's hashlib, integer
// arithmetic and zlib (see docs/bitchat-bridge.md, "Tests").
namespace {
std::vector<uint8_t> hex(const std::string& text) {
    CHECK(text.size() % 2 == 0);
    std::vector<uint8_t> out;
    for (size_t i = 0; i < text.size(); i += 2) out.push_back((uint8_t)std::stoul(text.substr(i, 2), nullptr, 16));
    return out;
}
const char *kTs = "0000019a12345678";
const uint64_t kTsValue = 0x0000019A12345678ULL;

// v1 MESSAGE, TTL 7, recipient + signature, payload "hi", signature 0x5A * 64
std::vector<uint8_t> golden() {
    std::string sig;
    for (int i = 0; i < 64; i++) sig += "5a";
    return hex(std::string("010207") + kTs + "03" + "0002" + "0102030405060708" + "ffffffffffffffff" + "6869" + sig);
}
void useRealSha() { test_support::use_reference_sha256 = true; }

// RFC 8032 section 7.1 test 1 (a public test key, never a device identity)
mesh::LocalIdentity rfcIdentity() {
    auto seed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    mesh::LocalIdentity id;
    id.fromSeed(seed.data());
    return id;
}
// zlib raw deflate (wbits -15, level 9) of kFixedText: a fixed-Huffman block
const char *kFixedRaw =
    "f348cdc9c957482bcacf5570ca2c49ce482c5154f0a08358554e6692425162b9424a6a5a4e6249aa42496a7189427e596a91"
    "82938fab4249be824f7e50a2426e6a71861e00";
const char *kFixedZlib =
    "78daf348cdc9c957482bcacf5570ca2c49ce482c5154f0a08358554e6692425162b9424a6a5a4e6249aa42496a7189427e59"
    "6a9182938fab4249be824f7e50a2426e6a71861e00626b38bc";
std::string fixedText() {
    std::string t;
    for (int i = 0; i < 6; i++) t += "Hello from Bitchat! ";
    return t + "zlib raw deflate test over BLE to LoRa mesh.";
}
// A dynamic-Huffman block (BTYPE 2) of 447 bytes
const char *kDynamicRaw =
    "3dd04b9684200c40d1ad6409fcd1e5a0c692d33474213570f705017a9a41ee4bb6ec8f1732b8fd2bbac0e117ef4bc0df9522"
    "4ad87d7914640ceed1e062c1189d8190b2b390dde1d302f7fbe332ae10d3819cc1e543e01c365ff6cb155e37b9fd070b8374"
    "9e7e470e751c23060139a553c246bc1abc26de74de12bf747e9d7c359a5f0d0aa8422f60bd8002c4f4e5e0d5e0f5e40df176"
    "f0cbe057e2ab407e255a4015a880fd175080e8be1cbc225e136f266f07bf0c7e9d7c259adf1e4501ed0a2a60bda00708f265"
    "e7d5e435f1a6f3f60b";
std::string dynamicText() {
    const char *words[] = {"mesh", "lora", "bitchat", "bridge", "relay", "node", "channel", "phone", "radio",
                           "packet", "signal", "antenna", "hill", "roof", "city", "square", "office"};
    std::string t;
    for (int i = 0; i < 60; i++) {
        if (i) t += " ";
        t += words[(i * 7 + 3) % 17] + std::to_string(i % 13);
    }
    return t;
}
// MESSAGE with IS_COMPRESSED carrying [BE16 original size][stream]
std::vector<uint8_t> compressedPacket(size_t originalSize, const std::vector<uint8_t>& stream) {
    std::vector<uint8_t> p = hex(std::string("010207") + kTs + "04");
    size_t len = 2 + stream.size();
    p.push_back((uint8_t)(len >> 8)); p.push_back((uint8_t)len);
    for (int i = 1; i <= 8; i++) p.push_back((uint8_t)i);
    p.push_back((uint8_t)(originalSize >> 8)); p.push_back((uint8_t)originalSize);
    p.insert(p.end(), stream.begin(), stream.end());
    return p;
}
BitchatMessage g_msg, g_msg2;
}

TEST(bitchat_sha_reference, "UNIT-BITCHAT-001", "Reference SHA-256 known answers and the #mesh channel key") {
    uint8_t out[32];
    test_support::sha256Reference(out, (const uint8_t *)"abc", 3);
    CHECK(std::vector<uint8_t>(out, out + 32) == hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    test_support::sha256Reference(out, nullptr, 0);
    CHECK(std::vector<uint8_t>(out, out + 32) == hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    test_support::sha256Reference(out, (const uint8_t *)"#mesh", 5);
    CHECK(std::vector<uint8_t>(out, out + 16) == hex("5b664cde0b08b220612113db980650f3"));
}

TEST(bitchat_roundtrip, "UNIT-BITCHAT-002", "v1 decode of an independent vector and encode round trip") {
    auto wire = golden();
    CHECK(wire.size() == 96u);
    CHECK(BitchatProtocol::frameLength(wire.data(), wire.size()) == 96);
    CHECK(BitchatProtocol::parseMessage(wire.data(), wire.size(), g_msg));
    CHECK(g_msg.version == 1 && g_msg.type == BITCHAT_MSG_MESSAGE && g_msg.ttl == 7);
    CHECK(g_msg.timestamp == kTsValue);
    CHECK(g_msg.hasRecipient() && g_msg.hasSignature() && !g_msg.isCompressed());
    CHECK(g_msg.getSenderId64() == 0x0807060504030201ULL);
    CHECK(g_msg.getRecipientId64() == 0xFFFFFFFFFFFFFFFFULL);
    CHECK(g_msg.payloadLength == 2 && memcmp(g_msg.payload, "hi", 2) == 0);
    CHECK(g_msg.signature[0] == 0x5A && g_msg.signature[63] == 0x5A);
    CHECK(BitchatProtocol::validateMessage(g_msg));
    uint8_t out[128];
    CHECK(BitchatProtocol::serializeMessage(g_msg, out, sizeof(out)) == 96u);
    CHECK(std::vector<uint8_t>(out, out + 96) == wire);
    CHECK(BitchatProtocol::serializeMessage(g_msg, out, 95) == 0u);
    // trailing bytes (wire padding) are ignored; any truncation is refused
    auto padded = wire; padded.insert(padded.end(), 20, 0x14);
    CHECK(BitchatProtocol::parseMessage(padded.data(), padded.size(), g_msg2));
    for (size_t n = 0; n < wire.size(); n++) CHECK(!BitchatProtocol::parseMessage(wire.data(), n, g_msg2));
}

TEST(bitchat_v2_route, "UNIT-BITCHAT-003", "v2 header and source route are parsed and skipped") {
    // v2: 4-byte length, HAS_RECIPIENT | HAS_ROUTE, route of 2 hops, payload "ok"
    auto wire = hex(std::string("020107") + kTs + "09" + "00000002" + "1111111111111111" + "2222222222222222" +
                    "02" + "aaaaaaaaaaaaaaaa" + "bbbbbbbbbbbbbbbb" + "6f6b");
    CHECK(BitchatProtocol::frameLength(wire.data(), 16) == 33);  // up to the hop count
    CHECK(BitchatProtocol::frameLength(wire.data(), wire.size()) == (int)wire.size());
    CHECK(BitchatProtocol::parseMessage(wire.data(), wire.size(), g_msg));
    CHECK(g_msg.version == 2 && g_msg.type == BITCHAT_MSG_ANNOUNCE);
    CHECK(g_msg.getSenderId64() == 0x1111111111111111ULL && g_msg.getRecipientId64() == 0x2222222222222222ULL);
    CHECK(g_msg.payloadLength == 2 && memcmp(g_msg.payload, "ok", 2) == 0);
    CHECK(!BitchatProtocol::parseMessage(wire.data(), wire.size() - 1, g_msg));
    // emitted again as v1, without the route
    uint8_t out[64];
    size_t n = BitchatProtocol::serializeMessage(g_msg, out, sizeof(out));
    CHECK(n == 14u + 16u + 2u && out[0] == 1 && out[11] == 0x01);
    // version 3 and an implausible length are not Bitchat packets
    wire[0] = 3;
    CHECK(BitchatProtocol::frameLength(wire.data(), wire.size()) == -1);
    CHECK(!BitchatProtocol::parseMessage(wire.data(), wire.size(), g_msg));
    CHECK(BitchatProtocol::frameLength(wire.data(), 13) == 0);
}

TEST(bitchat_preimage, "UNIT-BITCHAT-004", "Signing preimage zeroes TTL, clears signature and RSR flags, PKCS#7 pads") {
    auto wire = golden();
    wire[11] |= BITCHAT_FLAG_IS_RSR;
    CHECK(BitchatProtocol::parseMessage(wire.data(), wire.size(), g_msg));
    uint8_t pre[512];
    size_t n = BitchatProtocol::signingPreimage(g_msg, pre, sizeof(pre));
    std::vector<uint8_t> expected = hex(std::string("010200") + kTs + "01" + "0002" + "0102030405060708" +
                                        "ffffffffffffffff" + "6869");
    CHECK(expected.size() == 32u);
    expected.insert(expected.end(), 224, 0xE0);
    CHECK(n == 256u);
    CHECK(std::vector<uint8_t>(pre, pre + n) == expected);
    // TTL is not covered: a relayed copy verifies with the original signature
    auto id = rfcIdentity();
    uint8_t sig[64];
    id.sign(sig, pre, (int)n);
    g_msg.ttl = 3;
    uint8_t pre2[512];
    CHECK(BitchatProtocol::signingPreimage(g_msg, pre2, sizeof(pre2)) == n);
    CHECK(id.verify(sig, pre2, (int)n));
    g_msg.payload[0] ^= 1;
    CHECK(BitchatProtocol::signingPreimage(g_msg, pre2, sizeof(pre2)) == n);
    CHECK(!id.verify(sig, pre2, (int)n));
    // padding boundaries: 240 data bytes pad to 256; 241 would need 271 bytes of
    // padding, more than PKCS#7 can encode, so it stays unpadded; no room = unpadded
    uint8_t buf[600];
    CHECK(BitchatProtocol::applyPKCS7Padding(buf, 240, sizeof(buf)) == 256u && buf[255] == 16);
    CHECK(BitchatProtocol::applyPKCS7Padding(buf, 241, sizeof(buf)) == 241u);
    CHECK(BitchatProtocol::applyPKCS7Padding(buf, 300, sizeof(buf)) == 512u && buf[300] == 212 && buf[511] == 212);
    CHECK(BitchatProtocol::applyPKCS7Padding(buf, 300, 400) == 300u);
}

TEST(bitchat_announce, "UNIT-BITCHAT-005", "Signed announce passes the apps' identity checks") {
    useRealSha();
    auto id = rfcIdentity();
    uint8_t noise[32];
    crypto_eddsa_to_x25519(noise, id.pub_key);
    CHECK(std::vector<uint8_t>(noise, noise + 32) ==
          hex("d85e07ec22b0ad881537c2f44d662d1a143cf830c57aca4305d85c7a90f6b62e"));
    uint64_t peer = BitchatProtocol::derivePeerId(noise);
    CHECK(peer == 0x7647e716aee978e1ULL);

    BitchatProtocol::createAnnounce(g_msg, peer, "ZephCoreBridgeNode", noise, id.pub_key, kTsValue, 7);
    CHECK(g_msg.payloadLength == 83);
    uint8_t pre[512];
    size_t n = BitchatProtocol::signingPreimage(g_msg, pre, sizeof(pre));
    id.sign(g_msg.signature, pre, (int)n);
    g_msg.setHasSignature(true);
    uint8_t wire[256];
    size_t len = BitchatProtocol::serializeMessage(g_msg, wire, sizeof(wire));
    CHECK(len == 169u);
    std::vector<uint8_t> head = hex(std::string("010107") + kTs + "02" + "0053" + "e178e9ae16e74776" +
                                    "010d" + "5a657068436f726542726964" + "67" + "0220");
    CHECK(std::vector<uint8_t>(wire, wire + head.size()) == head);

    // What AnnouncementIdentityValidator and the signature check do on the phone
    CHECK(BitchatProtocol::parseMessage(wire, len, g_msg2));
    uint8_t tl = 0;
    const uint8_t *nick = BitchatProtocol::findTLV(g_msg2.payload, g_msg2.payloadLength, BITCHAT_TLV_NICKNAME, &tl);
    CHECK(nick && tl == 13 && memcmp(nick, "ZephCoreBridg", 13) == 0);
    const uint8_t *nk = BitchatProtocol::findTLV(g_msg2.payload, g_msg2.payloadLength, BITCHAT_TLV_NOISE_PUBKEY, &tl);
    CHECK(nk && tl == 32 && BitchatProtocol::derivePeerId(nk) == g_msg2.getSenderId64());
    const uint8_t *sk = BitchatProtocol::findTLV(g_msg2.payload, g_msg2.payloadLength, BITCHAT_TLV_ED25519_PUBKEY, &tl);
    CHECK(sk && tl == 32);
    mesh::Identity signer(sk);
    g_msg2.ttl = 6;  // as heard one hop further
    n = BitchatProtocol::signingPreimage(g_msg2, pre, sizeof(pre));
    CHECK(signer.verify(g_msg2.signature, pre, (int)n));
    // a sender ID not bound to the noise key is detectable
    g_msg2.senderId[0] ^= 1;
    CHECK(BitchatProtocol::derivePeerId(nk) != g_msg2.getSenderId64());
}

TEST(bitchat_inflate, "UNIT-BITCHAT-006", "Compressed payloads inflate: fixed and dynamic Huffman, raw and zlib") {
    auto text = fixedText();
    CHECK(text.size() == 164u);
    auto p = compressedPacket(text.size(), hex(kFixedRaw));
    CHECK(BitchatProtocol::frameLength(p.data(), p.size()) == (int)p.size());
    CHECK(BitchatProtocol::parseMessage(p.data(), p.size(), g_msg));
    CHECK(!g_msg.isCompressed() && g_msg.wirePayloadLength == 71);
    CHECK(std::string((const char *)g_msg.payload, g_msg.payloadLength) == text);

    p = compressedPacket(text.size(), hex(kFixedZlib));
    CHECK(BitchatProtocol::parseMessage(p.data(), p.size(), g_msg));
    CHECK(std::string((const char *)g_msg.payload, g_msg.payloadLength) == text);

    auto dyn = dynamicText();
    CHECK(dyn.size() == 447u);
    p = compressedPacket(dyn.size(), hex(kDynamicRaw));
    CHECK(BitchatProtocol::parseMessage(p.data(), p.size(), g_msg));
    CHECK(std::string((const char *)g_msg.payload, g_msg.payloadLength) == dyn);

    // v2 compressed packet: 4-byte payload length AND 4-byte original size prefix
    {
        auto stream = hex(kFixedRaw);
        std::vector<uint8_t> v2 = hex(std::string("020207") + kTs + "04");
        uint32_t plen = (uint32_t)(4 + stream.size());
        v2.push_back((uint8_t)(plen >> 24)); v2.push_back((uint8_t)(plen >> 16));
        v2.push_back((uint8_t)(plen >> 8));  v2.push_back((uint8_t)plen);
        for (int i = 1; i <= 8; i++) v2.push_back((uint8_t)i);
        uint32_t orig = (uint32_t)text.size();
        v2.push_back((uint8_t)(orig >> 24)); v2.push_back((uint8_t)(orig >> 16));
        v2.push_back((uint8_t)(orig >> 8));  v2.push_back((uint8_t)orig);
        v2.insert(v2.end(), stream.begin(), stream.end());
        CHECK(BitchatProtocol::frameLength(v2.data(), v2.size()) == (int)v2.size());
        CHECK(BitchatProtocol::parseMessage(v2.data(), v2.size(), g_msg));
        CHECK(g_msg.version == 2 && !g_msg.isCompressed());
        CHECK(std::string((const char *)g_msg.payload, g_msg.payloadLength) == text);
    }

    // corrupt stream, mismatched declared size, and an original size beyond the payload buffer
    auto bad = hex(kDynamicRaw);
    bad.resize(bad.size() / 2);
    p = compressedPacket(dyn.size(), bad);
    CHECK(!BitchatProtocol::parseMessage(p.data(), p.size(), g_msg));
    p = compressedPacket(text.size() + 1, hex(kFixedRaw));
    CHECK(!BitchatProtocol::parseMessage(p.data(), p.size(), g_msg));
    p = compressedPacket(BITCHAT_MAX_PAYLOAD_SIZE + 1, hex(kFixedRaw));
    CHECK(!BitchatProtocol::parseMessage(p.data(), p.size(), g_msg));
}

TEST(bitchat_packet_id, "UNIT-BITCHAT-007", "Packet ID is SHA-256 of type, sender, BE timestamp and payload") {
    useRealSha();
    g_msg.clear();
    g_msg.type = BITCHAT_MSG_MESSAGE;
    for (int i = 0; i < 8; i++) g_msg.senderId[i] = (uint8_t)(i + 1);
    g_msg.timestamp = kTsValue;
    memcpy(g_msg.payload, "hi", 2);
    g_msg.payloadLength = 2;
    uint8_t id[16];
    BitchatProtocol::computePacketId(g_msg, id);
    CHECK(std::vector<uint8_t>(id, id + 16) == hex("477a2d01eda101bfc083dccfccccbcc9"));
}

TEST(bitchat_validate, "UNIT-BITCHAT-008", "Never-bridged and unknown types and a zero sender are rejected") {
    g_msg.clear();
    g_msg.senderId[3] = 1;
    g_msg.type = BITCHAT_MSG_MESSAGE;
    CHECK(BitchatProtocol::validateMessage(g_msg));
    for (uint8_t t : {0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x00, 0x08, 0x42}) {
        g_msg.type = t;
        CHECK(!BitchatProtocol::validateMessage(g_msg));
    }
    g_msg.type = BITCHAT_MSG_REQUEST_SYNC;
    CHECK(BitchatProtocol::validateMessage(g_msg));
    memset(g_msg.senderId, 0, sizeof(g_msg.senderId));
    CHECK(!BitchatProtocol::validateMessage(g_msg));
}

TEST(bitchat_dedup, "UNIT-BITCHAT-009", "Duplicate cache matches the same packet and evicts the oldest entry") {
    static BitchatDuplicateCache cache;
    cache.clear();
    g_msg.clear();
    g_msg.type = BITCHAT_MSG_MESSAGE;
    g_msg.senderId[0] = 9;
    g_msg.timestamp = 1700000000000ULL;
    memcpy(g_msg.payload, "dup", 3);
    g_msg.payloadLength = 3;
    CHECK(!cache.isDuplicate(g_msg));
    CHECK(cache.isDuplicate(g_msg));
    g_msg.timestamp += 3000;  // the hash takes seconds, so only equal seconds collide...
    CHECK(!cache.isDuplicate(g_msg));
    g_msg.timestamp -= 3000;
    CHECK(cache.isDuplicate(g_msg));
    // two distinct messages sharing the first 16 payload bytes and length in the same second do not collide
    BitchatMessage a, b;
    a.clear(); b.clear();
    a.type = b.type = BITCHAT_MSG_MESSAGE;
    a.senderId[0] = b.senderId[0] = 7;
    a.timestamp = b.timestamp = 1700000000000ULL;
    const char *pa = "<VeryLongSenderName> [1/2] first";
    const char *pb = "<VeryLongSenderName> [2/2] secnd";
    memcpy(a.payload, pa, strlen(pa)); a.payloadLength = (uint16_t)strlen(pa);
    memcpy(b.payload, pb, strlen(pb)); b.payloadLength = (uint16_t)strlen(pb);
    CHECK(!cache.isDuplicate(a));
    CHECK(!cache.isDuplicate(b));
    CHECK(cache.isDuplicate(b));
    for (int i = 0; i < BITCHAT_DUPLICATE_CACHE_SIZE; i++) {  // ...and the ring evicts after 100
        g_msg2.clear();
        g_msg2.senderId[0] = 10;
        g_msg2.timestamp = 1700000000000ULL + 1000ULL * (i + 1);
        cache.addMessage(g_msg2);
    }
    CHECK(!cache.isDuplicate(g_msg));
}

// REQUEST_SYNC TLV 0x04 (types bitfield, little-endian), as sent by bitchat-android main
// (RequestSyncPacket.kt) and iOS (SyncTypeFlags.swift) since 2026-12.
TEST(bitchat_sync_types_absent, "UNIT-BITCHAT-010", "A REQUEST_SYNC without the types TLV means all types") {
    // P, M and data only (older apps)
    const uint8_t req[] = {0x01, 0x00, 0x01, 0x10,
                           0x02, 0x00, 0x04, 0x00, 0x00, 0x10, 0x00,
                           0x03, 0x00, 0x01, 0xAA};
    uint64_t types = 0xDEAD;
    CHECK(!BitchatProtocol::readRequestSyncTypes(req, sizeof(req), &types));
}

TEST(bitchat_sync_types_messages, "UNIT-BITCHAT-011", "The ANNOUNCE|MESSAGE sync round is read and covers messages") {
    // ANNOUNCE | MESSAGE = bits 0 and 1, one byte; sinceTimestamp after it
    const uint8_t req[] = {0x01, 0x00, 0x01, 0x10,
                           0x04, 0x00, 0x01, 0x03,
                           0x05, 0x00, 0x08, 0, 0, 0x01, 0x9B, 0x00, 0x00, 0x00, 0x00};
    uint64_t types = 0;
    CHECK(BitchatProtocol::readRequestSyncTypes(req, sizeof(req), &types));
    CHECK(types == 0x03u);
    CHECK(BitchatProtocol::syncTypesInclude(types, BITCHAT_MSG_ANNOUNCE));
    CHECK(BitchatProtocol::syncTypesInclude(types, BITCHAT_MSG_MESSAGE));
    CHECK(!BitchatProtocol::syncTypesInclude(types, BITCHAT_MSG_FRAGMENT_NEW));
}

TEST(bitchat_sync_types_fragments, "UNIT-BITCHAT-012", "The FRAGMENT|FILE_TRANSFER round (2-byte field) excludes messages") {
    // FRAGMENT | FILE_TRANSFER = bits 5 and 7; GROUP_MESSAGE bit 10 widens it to 2 bytes
    const uint8_t req[] = {0x04, 0x00, 0x02, 0xA0, 0x04};
    uint64_t types = 0;
    CHECK(BitchatProtocol::readRequestSyncTypes(req, sizeof(req), &types));
    CHECK(types == 0x04A0u);
    CHECK(!BitchatProtocol::syncTypesInclude(types, BITCHAT_MSG_MESSAGE));
    CHECK(BitchatProtocol::syncTypesInclude(types, BITCHAT_MSG_FRAGMENT_NEW));
    CHECK(BitchatProtocol::syncTypesInclude(types, BITCHAT_MSG_FILE_TRANSFER));
}

TEST(bitchat_sync_types_bad_length, "UNIT-BITCHAT-015", "A types TLV of 0 or more than 8 bytes is not read (all types)") {
    const uint8_t empty[] = {0x04, 0x00, 0x00};
    const uint8_t wide[] = {0x04, 0x00, 0x09, 1, 2, 3, 4, 5, 6, 7, 8, 9};
    uint64_t types = 0;
    CHECK(!BitchatProtocol::readRequestSyncTypes(empty, sizeof(empty), &types));
    CHECK(!BitchatProtocol::readRequestSyncTypes(wide, sizeof(wide), &types));
}

TEST(bitchat_sync_types_truncated, "UNIT-BITCHAT-013", "A truncated types TLV is not read") {
    const uint8_t req[] = {0x04, 0x00, 0x02, 0x03};  // claims 2 bytes, has 1
    uint64_t types = 0;
    CHECK(!BitchatProtocol::readRequestSyncTypes(req, sizeof(req), &types));
}

TEST(bitchat_sync_replay_mark, "UNIT-BITCHAT-014", "A sync replay sets TTL 0 and the RSR flag, outside the signature") {
    auto wire = golden();  // v1, TTL 7, flags recipient | signature
    auto before = wire;
    static BitchatMessage tx;
    CHECK(BitchatProtocol::parseMessage(before.data(), before.size(), tx));
    uint8_t pre1[600];
    size_t pre1Len = BitchatProtocol::signingPreimage(tx, pre1, sizeof(pre1));

    BitchatProtocol::markSyncReplay(wire.data(), wire.size());
    CHECK(wire[2] == 0);
    CHECK(wire[11] == 0x13);  // recipient 0x01 | signature 0x02 | request-sync response 0x10
    // Nothing else changes: payload and signature bytes are the originator's
    CHECK(memcmp(before.data() + 12, wire.data() + 12, wire.size() - 12) == 0);
    CHECK(memcmp(before.data(), wire.data(), 2) == 0);

    // The replay still parses and validates, and its signing preimage is unchanged
    static BitchatMessage rx;
    CHECK(BitchatProtocol::parseMessage(wire.data(), wire.size(), rx));
    CHECK(BitchatProtocol::validateMessage(rx));
    uint8_t pre2[600];
    size_t pre2Len = BitchatProtocol::signingPreimage(rx, pre2, sizeof(pre2));
    CHECK(pre1Len == pre2Len && memcmp(pre1, pre2, pre1Len) == 0);

    // v2 header (4-byte length): the flags byte is still at offset 11
    std::vector<uint8_t> v2 = hex(std::string("020207") + kTs + "02" + "00000002" + "0102030405060708" + "6869");
    BitchatProtocol::markSyncReplay(v2.data(), v2.size());
    CHECK(v2[2] == 0 && v2[11] == 0x12 && v2[12] == 0 && v2[15] == 2);

    // A buffer shorter than a header is left alone
    uint8_t shortBuf[4] = {1, 2, 7, 0};
    BitchatProtocol::markSyncReplay(shortBuf, sizeof(shortBuf));
    CHECK(shortBuf[2] == 7);
}
