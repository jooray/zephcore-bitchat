#include "test.h"
#include "sha256_reference.h"
#include <helpers/UTF8Helpers.h>
#include <helpers/bitchat/BitchatBridge.h>
#include <monocypher.h>
#include <cstring>
#include <string>
#include <vector>

// The bridge against a scripted mesh (BitchatMeshPort) and BLE link (BitchatLink).
// Phones are played by RFC 8032 test keys, so their packets carry real signatures
// and noise-derived peer IDs.
namespace {
const uint32_t BUILD_EPOCH = 1767225600u;      // 2026-01-01
const uint32_t NOW_EPOCH = 1795046400u;        // 2026-11-18
const uint64_t NOW_MS = (uint64_t)NOW_EPOCH * 1000ULL;

struct Sent { std::vector<uint8_t> secret; uint32_t ts; std::string sender, text; };

struct MockPort : BitchatMeshPort {
    uint64_t uptime = 100000;
    uint32_t rtc = NOW_EPOCH;
    std::vector<uint32_t> rtcSets;
    std::vector<Sent> sent;
    uint32_t rnd = 0;
    bool sendOk = true;
    uint64_t uptimeMs() override { return uptime; }
    uint32_t rtcNow() override { return rtc + (uint32_t)(uptime / 1000) - 100; }
    void rtcSet(uint32_t secs) override { rtcSets.push_back(secs); rtc = secs - (uint32_t)(uptime / 1000) + 100; }
    bool sendChannelText(mesh::GroupChannel& ch, uint32_t ts, const char *sender, const char *text) override {
        sent.push_back({std::vector<uint8_t>(ch.secret, ch.secret + 16), ts, sender, text});
        return sendOk;
    }
    uint32_t random(uint32_t max) override { return max ? rnd % max : 0; }
};

struct MockLink : BitchatLink {
    bool subscribed = true;
    std::vector<std::vector<uint8_t>> out;
    bool broadcast(const uint8_t *data, size_t len) override {
        out.emplace_back(data, data + len);
        return subscribed;
    }
    bool hasSubscriber() override { return subscribed; }
};

std::vector<uint8_t> hex(const std::string& text) {
    std::vector<uint8_t> out;
    for (size_t i = 0; i < text.size(); i += 2) out.push_back((uint8_t)std::stoul(text.substr(i, 2), nullptr, 16));
    return out;
}
mesh::LocalIdentity fromSeed(const char *seedHex) {
    auto seed = hex(seedHex);
    mesh::LocalIdentity id;
    id.fromSeed(seed.data());
    return id;
}

MockPort g_port;
MockLink g_link;
mesh::LocalIdentity g_self;
char g_name[] = "ZephBridge";
BitchatBridge g_bridge(g_port, g_link, g_self, g_name, BUILD_EPOCH);
BitchatMessage g_msg;

// A phone: RFC 8032 test 2 key
struct Phone {
    mesh::LocalIdentity id;
    uint8_t noise[32];
    uint64_t peer;
    Phone() : id(fromSeed("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")) {
        crypto_eddsa_to_x25519(noise, id.pub_key);
        peer = BitchatProtocol::derivePeerId(noise);
    }
    std::vector<uint8_t> packet(uint8_t type, uint8_t ttl, uint64_t ts, const std::string& payload,
                                bool sign = true, uint8_t flags = 0, uint64_t recipient = 0) {
        static BitchatMessage m;
        m.clear();
        m.type = type; m.ttl = ttl; m.timestamp = ts; m.flags = flags;
        m.setSenderId64(peer);
        if (flags & BITCHAT_FLAG_HAS_RECIPIENT) m.setRecipientId64(recipient);
        memcpy(m.payload, payload.data(), payload.size());
        m.payloadLength = (uint16_t)payload.size();
        if (sign) {
            uint8_t pre[2100];
            size_t n = BitchatProtocol::signingPreimage(m, pre, sizeof(pre));
            id.sign(m.signature, pre, (int)n);
            m.setHasSignature(true);
        }
        std::vector<uint8_t> wire(2200);
        wire.resize(BitchatProtocol::serializeMessage(m, wire.data(), wire.size()));
        return wire;
    }
    std::vector<uint8_t> announce(uint8_t ttl, uint64_t ts, const char *nick) {
        static BitchatMessage m;
        m.clear();
        BitchatProtocol::createAnnounce(m, peer, nick, noise, id.pub_key, ts, ttl);
        return packet(BITCHAT_MSG_ANNOUNCE, ttl, ts, std::string((const char *)m.payload, m.payloadLength));
    }
};

void setup() {
    test_support::use_reference_sha256 = true;
    g_self = fromSeed("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    g_bridge.begin();
}
void write(const std::vector<uint8_t>& p) { g_bridge.onLinkPacket(p.data(), p.size()); }
void advance(uint32_t ms) { g_port.uptime += ms; g_bridge.loop(); }
const std::string PHONE = "\xF0\x9F\x93\xB1 ";
bool parse(const std::vector<uint8_t>& w, BitchatMessage& m) { return BitchatProtocol::parseMessage(w.data(), w.size(), m); }
bool verifiedBy(const BitchatMessage& m, const uint8_t *pub) {
    static BitchatMessage copy;
    copy = m;
    uint8_t pre[600];
    size_t n = BitchatProtocol::signingPreimage(copy, pre, sizeof(pre));
    return m.hasSignature() && mesh::Identity(pub).verify(m.signature, pre, (int)n);
}
}

TEST(bitchat_bridge_identity, "UNIT-BITCHAT-BRIDGE-001", "Peer ID comes from the noise key and the #mesh channel from SHA256(#mesh)") {
    setup();
    uint8_t noise[32];
    crypto_eddsa_to_x25519(noise, g_self.pub_key);
    CHECK(memcmp(noise, g_bridge.getNoisePublicKey(), 32) == 0);
    CHECK(g_bridge.getPeerId() == 0x7647e716aee978e1ULL);
    auto key = hex("5b664cde0b08b220612113db980650f3");
    CHECK(memcmp(g_bridge.getMeshChannel().secret, key.data(), 16) == 0);
    uint8_t h[32];
    test_support::sha256Reference(h, key.data(), 16);
    CHECK(g_bridge.getMeshChannel().hash[0] == h[0]);
    for (int i = 16; i < 32; i++) CHECK(g_bridge.getMeshChannel().secret[i] == 0);
}

TEST(bitchat_bridge_rx_text, "UNIT-BITCHAT-BRIDGE-002", "A Bitchat public message reaches #mesh after the relay delay with its timestamp") {
    setup();
    Phone phone;
    uint64_t ts = NOW_MS + 500;
    g_port.rnd = 2500;
    write(phone.announce(7, NOW_MS, "carol"));
    write(phone.packet(BITCHAT_MSG_MESSAGE, 7, ts, "hello mesh"));
    CHECK(g_port.sent.empty());
    CHECK(g_bridge.msUntilNextWork() <= 2500u);
    advance(2400);
    CHECK(g_port.sent.empty());
    advance(100);
    CHECK(g_port.sent.size() == 1u);
    CHECK(g_port.sent[0].secret == hex("5b664cde0b08b220612113db980650f3"));
    CHECK(g_port.sent[0].sender == PHONE + "carol");
    CHECK(g_port.sent[0].text == "hello mesh");
    CHECK(g_port.sent[0].ts == NOW_EPOCH);
    CHECK(g_bridge.getMessagesRelayed() == 1u);
    // without a cached announce the sender is the low 16 bits of its peer ID
    Phone other;
    other.peer = 0x1122334455667788ULL;
    write(other.packet(BITCHAT_MSG_MESSAGE, 7, ts + 2000, "who am i", false));
    advance(3000);
    CHECK(g_port.sent.size() == 2u && g_port.sent[1].sender == PHONE + "7788");
}

TEST(bitchat_bridge_rx_filters, "UNIT-BITCHAT-BRIDGE-003", "Duplicates, relayed MeshCore echoes, other channels, DMs and live media stay off LoRa") {
    setup();
    Phone phone;
    auto msg = phone.packet(BITCHAT_MSG_MESSAGE, 7, NOW_MS, "once");
    write(msg);
    write(msg);
    CHECK(g_bridge.getDuplicatesDropped() == 1u);
    write(phone.packet(BITCHAT_MSG_MESSAGE, 7, NOW_MS + 1000, "<bob> relayed by another bridge"));
    // TLV message to another channel, and a TLV DM to #mesh
    std::string tlv;
    auto tlvMsg = [&](const std::string& chan) {
        std::string t;
        t += (char)0x40;                 // hasChannel
        t += std::string(8, '\0');       // timestamp
        t += (char)2; t += "id";
        t += (char)3; t += "dan";
        t += (char)0; t += (char)4; t += "text";
        t += (char)chan.size(); t += chan;
        return t;
    };
    write(phone.packet(BITCHAT_MSG_MESSAGE, 7, NOW_MS + 2000, tlvMsg("#general")));
    write(phone.packet(BITCHAT_MSG_MESSAGE, 7, NOW_MS + 3000, tlvMsg("#mesh"), true, BITCHAT_FLAG_HAS_RECIPIENT, 42));
    for (uint8_t t : {BITCHAT_MSG_VOICE_FRAME, BITCHAT_MSG_VIDEO_FRAME, BITCHAT_MSG_ANNOUNCE_V2, BITCHAT_MSG_FILE_TRANSFER})
        write(phone.packet(t, 7, NOW_MS + 4000 + t, "media"));
    // a TLV message to #mesh is relayed with the TLV sender name
    write(phone.packet(BITCHAT_MSG_MESSAGE, 7, NOW_MS + 5000, tlvMsg("#mesh")));
    advance(5000);
    CHECK(g_port.sent.size() == 2u);
    CHECK(g_port.sent[0].text == "once");
    CHECK(g_port.sent[1].sender == PHONE + "dan" && g_port.sent[1].text == "text");
}

TEST(bitchat_bridge_rx_long, "UNIT-BITCHAT-BRIDGE-004", "Long Bitchat messages go out as [i/n] parts 15 s apart within MeshCore's text limit") {
    setup();
    g_link.subscribed = false;  // announces would wake loop() first
    Phone phone;
    std::string nick(40, 'n');  // cut to 31 bytes
    write(phone.announce(6, NOW_MS, "x"));
    std::string body;
    for (int i = 0; i < 40; i++) body += "word" + std::to_string(i) + " ";
    body += "end";
    CHECK(body.size() >= 256u);  // past the delay queue: part 1 goes out at once
    write(phone.packet(BITCHAT_MSG_MESSAGE, 7, NOW_MS, body));
    CHECK(g_port.sent.size() == 1u);
    CHECK(g_port.sent[0].text.find("[1/") == 0u);
    CHECK(g_bridge.msUntilNextWork() == 15000u);
    advance(14999);
    CHECK(g_port.sent.size() == 1u);
    for (int i = 0; i < 8; i++) advance(15000);
    size_t n = g_port.sent.size();
    CHECK(n >= 2u && n <= 8u);
    std::string joined;
    for (size_t i = 0; i < n; i++) {
        const std::string& t = g_port.sent[i].text;
        std::string marker = "[" + std::to_string(i + 1) + "/" + std::to_string(n) + "] ";
        CHECK(t.find(marker) == 0u);
        CHECK(g_port.sent[i].ts == NOW_EPOCH);
        CHECK(g_port.sent[i].sender.size() + 2 + t.size() <= 160u);
        joined += t.substr(marker.size());
    }
    CHECK(joined == body);
    // a TLV sender name is cut to 31 bytes and every part still fits 160 bytes
    g_port.sent.clear();
    std::string t;
    t += (char)0x40;
    t += std::string(8, '\0');
    t += (char)2; t += "id";
    t += (char)nick.size(); t += nick;
    t += (char)(body.size() >> 8); t += (char)body.size(); t += body;
    t += (char)5; t += "#mesh";
    write(phone.packet(BITCHAT_MSG_MESSAGE, 7, NOW_MS + 9000, t));
    for (int i = 0; i < 9; i++) advance(15000);
    CHECK(g_port.sent.size() >= 3u);
    for (auto& s : g_port.sent) {
        CHECK(s.sender == PHONE + std::string(31, 'n'));
        CHECK(s.sender.size() + 2 + s.text.size() <= 160u);
    }
}

TEST(bitchat_bridge_tx_text, "UNIT-BITCHAT-BRIDGE-005", "A #mesh message reaches Bitchat as a signed <sender> text MESSAGE") {
    setup();
    mesh::GroupChannel ch = g_bridge.getMeshChannel();
    g_bridge.onMeshChannelMessage(ch, NOW_EPOCH, "alice: hello bitchat");
    CHECK(g_link.out.size() == 1u);
    CHECK(parse(g_link.out[0], g_msg));
    CHECK(g_msg.type == BITCHAT_MSG_MESSAGE && g_msg.ttl == 7 && g_msg.version == 1);
    CHECK(g_msg.getSenderId64() == g_bridge.getPeerId() && !g_msg.hasRecipient());
    CHECK(std::string((const char *)g_msg.payload, g_msg.payloadLength) == "<alice> hello bitchat");
    CHECK(g_msg.timestamp == NOW_MS);  // the RTC is plausible, so it is the clock
    CHECK(verifiedBy(g_msg, g_self.pub_key));
    // another channel and messages that came from Bitchat are not sent back
    mesh::GroupChannel other = ch;
    other.secret[0] ^= 1;
    g_bridge.onMeshChannelMessage(other, NOW_EPOCH, "bob: elsewhere");
    g_bridge.onMeshChannelMessage(ch, NOW_EPOCH, (PHONE + "carol: from a phone").c_str());
    CHECK(g_link.out.size() == 1u);
    // a long message is split into payloads iOS can verify, with strictly monotonic timestamps
    std::string longText(250, 'z');
    g_bridge.onMeshChannelMessage(ch, NOW_EPOCH, ("eve: " + longText).c_str());
    CHECK(g_link.out.size() == 4u);
    uint64_t prevTs = 0;
    for (size_t i = 1; i < 4; i++) {
        CHECK(parse(g_link.out[i], g_msg));
        CHECK(g_msg.payloadLength <= BITCHAT_MAX_PUBLIC_PAYLOAD);
        CHECK(std::string((const char *)g_msg.payload, 12).find("<eve> [") == 0u);
        CHECK(g_msg.timestamp > prevTs);
        prevTs = g_msg.timestamp;
        CHECK(verifiedBy(g_msg, g_self.pub_key));
    }
}

TEST(bitchat_bridge_pacing, "UNIT-BITCHAT-BRIDGE-006", "MeshCore to Bitchat is paced like the apps' spam buckets and drops whole messages") {
    setup();
    g_link.subscribed = false;  // no announces in the count
    mesh::GroupChannel ch = g_bridge.getMeshChannel();
    for (int i = 0; i < 8; i++) g_bridge.onMeshChannelMessage(ch, NOW_EPOCH, ("a: m" + std::to_string(i)).c_str());
    CHECK(g_link.out.size() == 6u);            // burst of 6
    CHECK(g_bridge.getTxQueued() == 2u);
    CHECK(g_bridge.msUntilNextWork() == 11000u);  // then 1 per 11 s
    advance(10999);
    CHECK(g_link.out.size() == 6u);
    advance(1);
    CHECK(g_link.out.size() == 7u);
    advance(11000);
    CHECK(g_link.out.size() == 8u && g_bridge.getTxQueued() == 0u);
    // timestamps are taken at release
    CHECK(parse(g_link.out[7], g_msg) && g_msg.timestamp == NOW_MS + 22000);
    // two links per 66 s at most: link tokens hold the third
    advance(120000);
    size_t before = g_link.out.size();
    g_bridge.onMeshChannelMessage(ch, NOW_EPOCH, "a: see example.com");
    g_bridge.onMeshChannelMessage(ch, NOW_EPOCH, "a: https://x.org/y");
    g_bridge.onMeshChannelMessage(ch, NOW_EPOCH, "a: www.z.net");
    CHECK(g_link.out.size() == before + 2);
    CHECK(g_bridge.msUntilNextWork() == 33000u);
    // the queue takes all parts of a message or none
    for (int i = 0; i < 6; i++) g_bridge.onMeshChannelMessage(ch, NOW_EPOCH, ("b: " + std::string(150, 'q')).c_str());
    CHECK(g_bridge.getTxDropped() >= 1u);
    CHECK(g_bridge.getTxQueued() <= (size_t)BITCHAT_TX_QUEUE_SIZE);
}

TEST(bitchat_bridge_sync, "UNIT-BITCHAT-BRIDGE-007", "REQUEST_SYNC replays cached packets with TTL 0 and RSR, honours the GCS filter and the recipient") {
    setup();
    Phone phone;
    auto msg = phone.packet(BITCHAT_MSG_MESSAGE, 7, NOW_MS, "cache me");
    write(msg);
    g_link.out.clear();
    write(phone.packet(BITCHAT_MSG_REQUEST_SYNC, 1, NOW_MS + 1000, "", false, BITCHAT_FLAG_HAS_RECIPIENT, 0x42));
    CHECK(g_link.out.empty());  // addressed to another peer
    write(phone.packet(BITCHAT_MSG_REQUEST_SYNC, 1, NOW_MS + 2000, "", false));
    // Sync reply sends cached messages plus our ANNOUNCE at TTL 0 (SYNC_TTL_HOPS, so
    // Android does not re-trigger DirectLinkAnnouncementPolicy -> REQUEST_SYNC ping-pong).
    CHECK(g_link.out.size() == 2u);
    auto expect = msg;
    expect[2] = 0;                      // TTL 0
    expect[11] |= 0x10;  // RSR: iOS accepts older packets only as sync replies
    CHECK(g_link.out[0] == expect);
    CHECK(g_link.out[1][1] == BITCHAT_MSG_ANNOUNCE && g_link.out[1][2] == 0);
    // Build a real Android/iOS RequestSyncPacket TLV (2-byte BE length, P, M, GR bitstream):
    // h64 = BE64(SHA-256(packetId16)[0..7]) & 0x7fff_ffff_ffff_ffff; bucket = h64 % M (0 -> 1);
    // deltas encoded as q=(delta-1)>>P unary ones + 0 + P-bit remainder (delta-1)&((1<<P)-1).
    auto buildGcsPayload = [](const std::vector<uint64_t>& sortedBuckets, uint8_t p, uint32_t m,
                              bool withSince = false, uint64_t sinceMs = 0) {
        std::vector<uint8_t> bits;
        uint64_t prev = 0;
        uint64_t mask = (1ULL << p) - 1;
        for (uint64_t v : sortedBuckets) {
            uint64_t delta = v - prev;
            prev = v;
            uint64_t q = (delta - 1) >> p;
            uint64_t r = (delta - 1) & mask;
            for (uint64_t k = 0; k < q; k++) bits.push_back(1);
            bits.push_back(0);
            for (int k = p - 1; k >= 0; k--) bits.push_back((uint8_t)((r >> k) & 1));
        }
        while (bits.size() % 8 != 0) bits.push_back(0);
        std::string bs;
        for (size_t i = 0; i < bits.size(); i += 8) {
            uint8_t byte = 0;
            for (int j = 0; j < 8; j++) byte = (uint8_t)((byte << 1) | bits[i + j]);
            bs.push_back((char)byte);
        }
        auto putTlv = [](std::string& out, uint8_t t, const std::string& val) {
            out.push_back((char)t);
            out.push_back((char)(val.size() >> 8));
            out.push_back((char)(val.size() & 0xFF));
            out.append(val);
        };
        std::string out;
        putTlv(out, 0x01, std::string(1, (char)p));
        uint8_t mb[4] = {(uint8_t)(m >> 24), (uint8_t)(m >> 16), (uint8_t)(m >> 8), (uint8_t)m};
        putTlv(out, 0x02, std::string((const char *)mb, 4));
        putTlv(out, 0x03, bs);
        if (withSince) {
            uint8_t sb[8];
            BitchatProtocol::writeBE64(sb, sinceMs);
            putTlv(out, 0x05, std::string((const char *)sb, 8));
        }
        return out;
    };
    auto bucketOf = [](const uint8_t id16[16], uint32_t m) {
        uint8_t d[32];
        test_support::sha256Reference(d, id16, 16);
        uint64_t h64 = BitchatProtocol::readBE64(d) & 0x7FFFFFFFFFFFFFFFULL;
        uint64_t v = h64 % m;
        return v == 0 ? 1ULL : v;
    };
    CHECK(parse(msg, g_msg));
    uint8_t id[16];
    BitchatProtocol::computePacketId(g_msg, id);
    const uint8_t kP = 10;
    const uint32_t kM = 4096;
    uint64_t b = bucketOf(id, kM);
    // Filter containing another lower bucket plus this packet's bucket
    std::vector<uint64_t> has = (b > 5) ? std::vector<uint64_t>{3, b} : std::vector<uint64_t>{b, b + 5};
    std::string gcsHas = buildGcsPayload(has, kP, kM);
    g_link.out.clear();
    write(phone.packet(BITCHAT_MSG_REQUEST_SYNC, 1, NOW_MS + 3000, gcsHas, false, BITCHAT_FLAG_HAS_RECIPIENT, g_bridge.getPeerId()));
    CHECK(g_link.out.size() == 1u && g_link.out[0][1] == BITCHAT_MSG_ANNOUNCE && g_link.out[0][2] == 0);
    // Filter without this packet's bucket gets the packet
    uint64_t otherBucket = (b + 1 < kM) ? (b + 1) : 2;
    std::string gcsMiss = buildGcsPayload({otherBucket}, kP, kM);
    g_link.out.clear();
    write(phone.packet(BITCHAT_MSG_REQUEST_SYNC, 1, NOW_MS + 4000, gcsMiss, false, BITCHAT_FLAG_HAS_RECIPIENT, 0xFFFFFFFFFFFFFFFFULL));
    CHECK(g_link.out.size() == 2u && g_link.out[0] == expect && g_link.out[1][1] == BITCHAT_MSG_ANNOUNCE);
    // iOS sinceTimestamp TLV (0x05) skips packets older than the cursor
    std::string gcsSince = buildGcsPayload({otherBucket}, kP, kM, true, NOW_MS + 1);
    g_link.out.clear();
    write(phone.packet(BITCHAT_MSG_REQUEST_SYNC, 1, NOW_MS + 4500, gcsSince, false));
    CHECK(g_link.out.size() == 1u && g_link.out[0][1] == BITCHAT_MSG_ANNOUNCE);
    // our own MeshCore relays are cached too, and expire after 5 minutes
    mesh::GroupChannel ch = g_bridge.getMeshChannel();
    g_bridge.onMeshChannelMessage(ch, NOW_EPOCH, "a: mine");
    g_port.uptime += 300001;
    g_link.out.clear();
    write(phone.packet(BITCHAT_MSG_REQUEST_SYNC, 1, NOW_MS + 5000, "", false));
    CHECK(g_link.out.size() == 1u && g_link.out[0][1] == BITCHAT_MSG_ANNOUNCE);
}

TEST(bitchat_bridge_clock_untrusted, "UNIT-BITCHAT-BRIDGE-008", "An implausible clock takes a direct announce and sets the RTC forward") {
    setup();
    g_port.rtc = 1000;  // 1970: no plausible time
    Phone phone;
    CHECK(g_bridge.getCurrentTimeMs() == (uint64_t)BUILD_EPOCH * 1000ULL + g_port.uptime);
    write(phone.announce(6, NOW_MS, "relayed"));  // TTL 6: relayed, never a time source
    CHECK(!g_bridge.isTimeSynced());
    write(phone.announce(7, NOW_MS, "direct"));
    CHECK(g_bridge.isTimeSynced());
    CHECK(g_bridge.getCurrentTimeMs() == NOW_MS);
    CHECK(g_port.rtcSets.size() == 1u && g_port.rtcSets[0] == NOW_EPOCH);
    // a later verified announce from another peer moves it forward, RTC included
    g_port.uptime += 20000;
    Phone two;
    two.id = fromSeed("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
    crypto_eddsa_to_x25519(two.noise, two.id.pub_key);
    two.peer = BitchatProtocol::derivePeerId(two.noise);
    write(two.announce(7, NOW_MS + 20000 + 600000, "ahead"));
    CHECK(g_bridge.getCurrentTimeMs() == NOW_MS + 620000);
    CHECK(g_port.rtcSets.size() == 2u && g_port.rtcSets[1] == NOW_EPOCH + 620);
    // one peer can not move it back, and the RTC never moves back
    g_port.uptime += 20000;
    write(phone.announce(7, NOW_MS + 40000, "behind"));
    CHECK(g_bridge.getCurrentTimeMs() == NOW_MS + 640000);
    CHECK(g_port.rtcSets.size() == 2u);
}

TEST(bitchat_bridge_clock_trusted, "UNIT-BITCHAT-BRIDGE-009", "A plausible RTC is left alone and unverified announces do not move a trusted clock") {
    setup();
    Phone phone;
    // forged: sender ID not derived from the announced noise key
    auto forged = phone.announce(7, NOW_MS + 3600000, "forged");
    forged[14] ^= 1;
    write(forged);
    CHECK(!g_bridge.isTimeSynced());
    // a bad signature is not taken either (verification is rate limited to one per 10 s)
    g_port.uptime += 10000;
    auto badSig = phone.announce(7, NOW_MS + 3600000, "badsig");
    badSig[badSig.size() - 1] ^= 1;
    write(badSig);
    CHECK(!g_bridge.isTimeSynced());
    // within 60 s: nothing to do
    g_port.uptime += 10000;
    write(phone.announce(7, NOW_MS + 20000 + 30000, "close"));
    CHECK(!g_bridge.isTimeSynced());
    // a verified, later time: the bridge clock moves, the trusted RTC does not
    g_port.uptime += 10000;
    write(phone.announce(7, NOW_MS + 30000 + 3600000, "ahead"));
    CHECK(g_bridge.isTimeSynced());
    CHECK(g_bridge.getCurrentTimeMs() == NOW_MS + 30000 + 3600000);
    CHECK(g_port.rtcSets.empty());
    // messages older than the first sync are stale history
    write(phone.packet(BITCHAT_MSG_MESSAGE, 7, NOW_MS, "old"));
    advance(4000);
    CHECK(g_port.sent.empty());
}

TEST(bitchat_bridge_fragments, "UNIT-BITCHAT-BRIDGE-010", "Fragments are reassembled in order and the message relayed") {
    setup();
    Phone phone;
    std::string body(300, 'f');
    auto whole = phone.packet(BITCHAT_MSG_MESSAGE, 7, NOW_MS, body);
    auto frag = [&](const char *fid, uint16_t idx, uint16_t total, size_t from, size_t len, uint64_t ts) {
        std::string p = fid;
        p += (char)(idx >> 8); p += (char)idx; p += (char)(total >> 8); p += (char)total;
        p += (char)BITCHAT_MSG_MESSAGE;
        p.append((const char *)whole.data() + from, len);
        return phone.packet(BITCHAT_MSG_FRAGMENT_NEW, 7, ts, p, false);
    };
    size_t third = whole.size() / 3, last = whole.size() - 2 * third;
    // out of order: index 1 first is dropped, then the set breaks at the gap
    write(frag("FRAGID01", 1, 3, third, third, NOW_MS + 1000));
    write(frag("FRAGID01", 0, 3, 0, third, NOW_MS + 2000));
    write(frag("FRAGID01", 2, 3, 2 * third, last, NOW_MS + 3000));
    advance(4000);
    CHECK(g_port.sent.empty());
    // in order it completes; a repeated index is ignored
    write(frag("FRAGID02", 0, 3, 0, third, NOW_MS + 10000));
    write(frag("FRAGID02", 0, 3, 0, third, NOW_MS + 11000));
    write(frag("FRAGID02", 1, 3, third, third, NOW_MS + 12000));
    // the last fragment completes it: 300 bytes skip the relay delay, part 1 goes now
    write(frag("FRAGID02", 2, 3, 2 * third, last, NOW_MS + 13000));
    CHECK(g_port.sent.size() == 1u);
    CHECK(g_port.sent[0].text.find("[1/3] ") == 0u);
    advance(15000);
    advance(15000);
    CHECK(g_port.sent.size() == 3u);
    CHECK(g_port.sent[2].text.find("[3/3] ") == 0u);
}

TEST(bitchat_bridge_announce, "UNIT-BITCHAT-BRIDGE-011", "Announces on subscribe, every 4 s until the phone writes, then 15 s, and answer PING") {
    setup();
    g_link.subscribed = false;
    advance(20000);
    CHECK(g_link.out.empty());
    CHECK(g_bridge.msUntilNextWork() == UINT32_MAX);
    g_link.subscribed = true;
    g_bridge.onClientSubscribed();
    CHECK(g_bridge.msUntilNextWork() == 0u);
    advance(0);
    CHECK(g_link.out.size() == 1u);
    CHECK(parse(g_link.out[0], g_msg));
    CHECK(g_msg.type == BITCHAT_MSG_ANNOUNCE && g_msg.ttl == 7);
    CHECK(g_link.out[0].size() == 14u + 8u + 2u + 10u + 34u + 34u + 64u);
    uint8_t len = 0;
    const uint8_t *nk = BitchatProtocol::findTLV(g_msg.payload, g_msg.payloadLength, BITCHAT_TLV_NOISE_PUBKEY, &len);
    CHECK(nk && BitchatProtocol::derivePeerId(nk) == g_msg.getSenderId64());
    CHECK(verifiedBy(g_msg, g_self.pub_key));
    advance(3999);
    CHECK(g_link.out.size() == 1u);
    advance(1);
    CHECK(g_link.out.size() == 2u);
    Phone phone;
    write(phone.packet(BITCHAT_MSG_PING, 7, NOW_MS + 5000, "", false));
    CHECK(g_link.out.size() == 3u && parse(g_link.out[2], g_msg));
    CHECK(g_msg.type == BITCHAT_MSG_PONG && g_msg.ttl == 1 && g_msg.getRecipientId64() == phone.peer);
    advance(4000);
    CHECK(g_link.out.size() == 3u);   // heard from: 15 s now
    advance(11000);
    CHECK(g_link.out.size() == 4u);
}

TEST(bitchat_bridge_links, "UNIT-BITCHAT-BRIDGE-012", "Code points and links are counted like the app's spam filter") {
    CHECK(BitchatBridge::countCodePoints("a\xC5\xBE\xE2\x82\xAC\xF0\x9F\x93\xA1") == 4u);
    CHECK(BitchatBridge::countLinks("plain words, no links.") == 0u);
    CHECK(BitchatBridge::countLinks("see (https://a.b/c) and www.x.y") == 2u);
    CHECK(BitchatBridge::countLinks("bare example.com/path but not a@b.com or v1.2") == 1u);
    CHECK(BitchatBridge::countLinks("HTTP://UPPER.case") == 1u);
}

TEST(bitchat_bridge_leave_and_cold_ts, "UNIT-BITCHAT-BRIDGE-013", "LEAVE evicts peer nickname and cold RTC does not underflow message timestamps") {
    setup();
    g_port.rtc = 100;  // cold boot RTC (< 3600s)
    Phone phone;
    write(phone.announce(6, NOW_MS, "carol"));
    write(phone.packet(BITCHAT_MSG_MESSAGE, 7, NOW_MS, "cold boot msg"));
    advance(3500);
    CHECK(g_port.sent.size() == 1u);
    CHECK(g_port.sent[0].sender == PHONE + "carol");
    CHECK(g_port.sent[0].ts == NOW_EPOCH);  // preserved plausible phone timestamp, no uint32 underflow
    // LEAVE evicts cached nickname
    write(phone.packet(BITCHAT_MSG_LEAVE, 7, NOW_MS + 5000, "", false));
    write(phone.packet(BITCHAT_MSG_MESSAGE, 7, NOW_MS + 6000, "after leave"));
    advance(3500);
    CHECK(g_port.sent.size() == 2u);
    char hexId[8];
    snprintf(hexId, sizeof(hexId), "%04X", (unsigned)(phone.peer & 0xFFFF));
    CHECK(g_port.sent[1].sender == PHONE + std::string(hexId));
}

TEST(bitchat_bridge_encrypted_tlv_dropped, "UNIT-BITCHAT-BRIDGE-014", "Encrypted TLV message with empty plaintext is dropped instead of relayed blank") {
    setup();
    Phone phone;
    // TLV: flags=0xC0 (isEncrypted | hasChannel), ts(8), idLen=1 'a', senderLen=5 "alice", contentLen=4 "xxxx", chanLen=5 "#mesh"
    std::vector<uint8_t> tlv = {
        0xC0,
        0, 0, 0, 0, 0, 0, 0, 1,
        1, 'a',
        5, 'a', 'l', 'i', 'c', 'e',
        0, 4, 'x', 'x', 'x', 'x',
        5, '#', 'm', 'e', 's', 'h'
    };
    write(phone.packet(BITCHAT_MSG_MESSAGE, 7, NOW_MS + 1000, std::string((const char *)tlv.data(), tlv.size())));
    advance(3500);
    CHECK(g_port.sent.empty());
}

TEST(bitchat_bridge_sync_rounds, "UNIT-BITCHAT-BRIDGE-015", "REQUEST_SYNC rounds (TLV 0x04) replay messages only to a round that asks for them") {
    setup();
    Phone phone;
    auto msg = phone.packet(BITCHAT_MSG_MESSAGE, 7, NOW_MS, "round trip");
    write(msg);
    auto types = [](std::initializer_list<uint8_t> bytes) {
        std::string out;
        out.push_back((char)0x04);
        out.push_back((char)0);
        out.push_back((char)bytes.size());
        for (uint8_t b : bytes) out.push_back((char)b);
        return out;
    };
    auto expect = msg;
    expect[2] = 0;
    expect[11] |= 0x10;
    // FRAGMENT | FILE_TRANSFER round: only our TTL 0 announce
    g_link.out.clear();
    write(phone.packet(BITCHAT_MSG_REQUEST_SYNC, 1, NOW_MS + 1000, types({0xA0, 0x04}), false));
    CHECK(g_link.out.size() == 1u && g_link.out[0][1] == BITCHAT_MSG_ANNOUNCE && g_link.out[0][2] == 0);
    // ANNOUNCE | MESSAGE round: the cached message, then the announce
    g_link.out.clear();
    write(phone.packet(BITCHAT_MSG_REQUEST_SYNC, 1, NOW_MS + 2000, types({0x03}), false));
    CHECK(g_link.out.size() == 2u && g_link.out[0] == expect && g_link.out[1][1] == BITCHAT_MSG_ANNOUNCE);
    // A malformed types TLV is treated like an old app's request (all types)
    g_link.out.clear();
    std::string bad = types({0x03});
    bad[2] = 9;
    write(phone.packet(BITCHAT_MSG_REQUEST_SYNC, 1, NOW_MS + 3000, bad, false));
    CHECK(g_link.out.size() == 2u && g_link.out[0] == expect);
}

namespace {
bool validUtf8(const std::string& s) { return mesh::validUtf8PrefixLength(s.c_str(), s.size()) == s.size(); }
std::string nickOf(const std::vector<uint8_t>& wire) {
    BitchatMessage m;
    CHECK(parse(wire, m) && m.type == BITCHAT_MSG_ANNOUNCE);
    uint8_t len = 0;
    const uint8_t *nick = BitchatProtocol::findTLV(m.payload, m.payloadLength, BITCHAT_TLV_NICKNAME, &len);
    CHECK(nick != nullptr);
    return std::string((const char *)nick, len);
}
}

TEST(bitchat_bridge_utf8_announce, "UNIT-BITCHAT-BRIDGE-016", "The announced node name is cut on a code point: iOS ignores an announce that is not UTF-8") {
    setup();
    struct { const char *name, *sent; } cases[] = {
        {"Povazska \xC5\xBDilina", "Povazska \xC5\xBDil"},
        {"Horna Str\xC3\xA1\xC5\x88 12", "Horna Str\xC3\xA1\xC5\x88"},
        {"Stary Hrad \xF0\x9F\x8F\xB0", "Stary Hrad "},
        {"twelve bytes\xC5\xBE", "twelve bytes"},
        {"Bad\xF0\x9F name", "Bad name"},
    };
    for (auto& c : cases) {
        BitchatBridge bridge(g_port, g_link, g_self, c.name, BUILD_EPOCH);
        bridge.begin();
        bridge.onClientSubscribed();
        g_link.out.clear();
        bridge.loop();
        CHECK(g_link.out.size() == 1u);
        CHECK(nickOf(g_link.out[0]) == c.sent);
    }
}

TEST(bitchat_bridge_utf8_nick, "UNIT-BITCHAT-BRIDGE-017", "A long phone nickname is cut on a code point before it goes to LoRa") {
    setup();
    Phone phone;
    // 14 ASCII bytes and a two-byte letter across the 15-byte limit
    auto ann = [&](const std::string& nick, uint64_t ts) {
        std::string tlv;
        tlv += (char)BITCHAT_TLV_NICKNAME; tlv += (char)nick.size(); tlv += nick;
        return phone.packet(BITCHAT_MSG_ANNOUNCE, 6, ts, tlv);
    };
    write(ann("Frantisek Hora\xC5\x88", NOW_MS));
    write(phone.packet(BITCHAT_MSG_MESSAGE, 7, NOW_MS, "ahoj"));
    advance(4000);
    CHECK(g_port.sent.size() == 1u);
    CHECK(g_port.sent[0].sender == PHONE + "Frantisek Hora");
}

TEST(bitchat_bridge_utf8_out, "UNIT-BITCHAT-BRIDGE-018", "Broken UTF-8 from MeshCore is removed: iOS drops a message that does not decode") {
    setup();
    static BitchatMessage m;
    // text cut inside an emoji by the sender's length limit
    g_bridge.onMeshChannelMessage(g_bridge.getMeshChannel(), NOW_EPOCH, "bob: vidime sa \xF0\x9F\x98");
    CHECK(g_link.out.size() == 1u && parse(g_link.out[0], m));
    CHECK(std::string((const char *)m.payload, m.payloadLength) == "<bob> vidime sa ");
    // a sender name longer than the 31 bytes kept, with a letter across the cut
    g_bridge.onMeshChannelMessage(g_bridge.getMeshChannel(), NOW_EPOCH,
                                  (std::string(30, 'n') + "\xC5\xBE: hi").c_str());
    CHECK(g_link.out.size() == 2u && parse(g_link.out[1], m));
    CHECK(std::string((const char *)m.payload, m.payloadLength) == "<" + std::string(30, 'n') + "> hi");
    CHECK(verifiedBy(m, g_self.pub_key));
    CHECK(validUtf8(std::string((const char *)m.payload, m.payloadLength)));
}

TEST(bitchat_bridge_clock_corrected, "UNIT-BITCHAT-BRIDGE-019", "A clock taken from a phone running ahead does not mute the bridge once it is corrected") {
    setup();
    g_port.rtc = 1000;  // no plausible time after a reset
    const uint64_t DAY = 86400000ULL;
    Phone phone;
    auto wrong = phone.announce(7, NOW_MS + DAY, "ahead");
    wrong[wrong.size() - 1] ^= 1;  // unverified, so the clock stays weak
    write(wrong);
    CHECK(g_bridge.getCurrentTimeMs() == NOW_MS + DAY);
    g_bridge.onMeshChannelMessage(g_bridge.getMeshChannel(), NOW_EPOCH, "bob: early");
    // the next verified announce is right
    g_port.uptime += 15000;
    write(phone.announce(7, NOW_MS + 15000, "carol"));
    CHECK(g_bridge.getCurrentTimeMs() == NOW_MS + 15000);
    // the phone is heard on LoRa
    write(phone.packet(BITCHAT_MSG_MESSAGE, 7, NOW_MS + 16000, "hello"));
    advance(4000);
    CHECK(g_port.sent.size() == 1u && g_port.sent[0].text == "hello");
    // and MeshCore in Bitchat, with a time the apps accept
    g_link.out.clear();
    g_bridge.onMeshChannelMessage(g_bridge.getMeshChannel(), NOW_EPOCH, "bob: later");
    static BitchatMessage m;
    CHECK(g_link.out.size() == 1u && parse(g_link.out[0], m));
    CHECK(m.timestamp == g_bridge.getCurrentTimeMs());
}
