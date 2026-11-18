// Ported from the MeshCore-BitChat fork (test/test_bitchat_split).
#include "test.h"
#include <helpers/bitchat/BitchatTextSplit.h>
#include <cstring>
#include <string>
#include <vector>

namespace {
std::vector<std::string> splitAll(const char *sender, const char *body, size_t maxPayload, bool *truncated = nullptr) {
    BitchatTextSplitter s(sender, body, maxPayload);
    std::vector<std::string> out;
    char buf[1100];
    size_t n;
    while ((n = s.next(buf)) > 0) {
        CHECK(n == strlen(buf));
        out.push_back(std::string(buf, n));
    }
    CHECK(s.count() == out.size());
    if (truncated) *truncated = s.truncated();
    return out;
}
bool validUtf8(const std::string& s) {
    size_t i = 0;
    while (i < s.size()) {
        uint8_t c = (uint8_t)s[i];
        size_t n = c < 0x80 ? 1 : (c & 0xE0) == 0xC0 ? 2 : (c & 0xF0) == 0xE0 ? 3 : (c & 0xF8) == 0xF0 ? 4 : 0;
        if (n == 0 || i + n > s.size()) return false;
        for (size_t k = 1; k < n; k++) if (((uint8_t)s[i + k] & 0xC0) != 0x80) return false;
        i += n;
    }
    return true;
}
// Removes "<sender> " and an optional "[i/n] " marker
std::string pieceOf(const std::string& chunk) {
    size_t p = chunk.find("> ");
    std::string rest = chunk.substr(p + 2);
    if (rest.size() >= 6 && rest[0] == '[' && rest[2] == '/' && rest[4] == ']' && rest[5] == ' ') rest = rest.substr(6);
    return rest;
}
}

TEST(bitchat_split_limit, "UNIT-BITCHAT-SPLIT-001", "Default payload limit is below the iOS compression threshold") {
    CHECK(BITCHAT_MAX_PUBLIC_PAYLOAD <= 99);
}
TEST(bitchat_split_short, "UNIT-BITCHAT-SPLIT-002", "Short message is one chunk without a part marker") {
    auto chunks = splitAll("alice", "hello world", 99);
    CHECK(chunks.size() == 1u);
    CHECK(chunks[0] == "<alice> hello world");
}
TEST(bitchat_split_exact, "UNIT-BITCHAT-SPLIT-003", "Exactly the limit fits one chunk and one byte more splits in two") {
    std::string body(99 - 8, 'x');  // "<alice> " is 8 bytes
    auto one = splitAll("alice", body.c_str(), 99);
    CHECK(one.size() == 1u && one[0].size() == 99u);
    body += 'x';
    auto two = splitAll("alice", body.c_str(), 99);
    CHECK(two.size() == 2u);
    CHECK(two[0].find("<alice> [1/2] ") == 0u);
    CHECK(two[1].find("<alice> [2/2] ") == 0u);
    CHECK(body == pieceOf(two[0]) + pieceOf(two[1]));
}
TEST(bitchat_split_bounds, "UNIT-BITCHAT-SPLIT-004", "Every chunk stays within the limit and keeps the sender prefix") {
    std::string body;
    for (int i = 0; i < 30; i++) body += "word" + std::to_string(i) + " ";
    for (size_t max : {32u, 60u, 99u, 150u}) {
        auto chunks = splitAll("Bob 42", body.c_str(), max);
        CHECK(chunks.size() >= 2u);
        for (auto& c : chunks) {
            CHECK(c.size() <= max);
            CHECK(c.find("<Bob 42> [") == 0u);  // older bridges recognise "<name> " and skip it
        }
    }
}
TEST(bitchat_split_words, "UNIT-BITCHAT-SPLIT-005", "Cuts prefer whitespace and lose no words") {
    const char *body =
        "The quick brown fox jumps over the lazy dog while the MeshCore bridge carries the text "
        "across LoRa to people who are far away from any phone signal at all.";
    auto chunks = splitAll("carol", body, 99);
    CHECK(chunks.size() >= 2u);
    std::string joined;
    for (size_t i = 0; i < chunks.size(); i++) {
        std::string p = pieceOf(chunks[i]);
        CHECK(p.front() != ' ' && p.back() != ' ');
        if (i > 0) joined += " ";
        joined += p;
    }
    CHECK(std::string(body) == joined);
}
TEST(bitchat_split_utf8, "UNIT-BITCHAT-SPLIT-006", "Hard cuts never split a UTF-8 sequence") {
    std::string body;
    for (int i = 0; i < 40; i++) body += "\xC5\xBE\xE2\x82\xAC\xF0\x9F\x93\xA1";
    auto chunks = splitAll("dave", body.c_str(), 99);
    std::string joined;
    for (auto& c : chunks) {
        CHECK(c.size() <= 99u);
        CHECK(validUtf8(c));
        joined += pieceOf(c);
    }
    CHECK(body == joined);
}
TEST(bitchat_split_long_name, "UNIT-BITCHAT-SPLIT-007", "Long sender names are cut on a code point to half the payload") {
    std::string name;
    for (int i = 0; i < 40; i++) name += "\xC3\xA9";
    auto chunks = splitAll(name.c_str(), "hi", 99);
    CHECK(chunks.size() == 1u);
    CHECK(validUtf8(chunks[0]));
    CHECK(chunks[0].size() <= 99u);
    CHECK(chunks[0].find("> ") <= 99u / 2);
}
TEST(bitchat_split_meshcore_max, "UNIT-BITCHAT-SPLIT-008", "The longest MeshCore text fits without truncation") {
    std::string body(200, 'a');
    bool truncated = true;
    auto chunks = splitAll("0123456789012345678901234567890", body.c_str(), 99, &truncated);
    CHECK(!truncated);
    CHECK(chunks.size() <= 9u);
    std::string joined;
    for (auto& c : chunks) joined += pieceOf(c);
    CHECK(body == joined);
}
TEST(bitchat_split_truncate, "UNIT-BITCHAT-SPLIT-009", "Text beyond nine chunks is truncated and reported") {
    std::string body(2000, 'b');
    bool truncated = false;
    auto chunks = splitAll("eve", body.c_str(), 99, &truncated);
    CHECK(truncated);
    CHECK(chunks.size() == 9u);
    CHECK(chunks[8].find("<eve> [9/9] ") == 0u);
}
TEST(bitchat_split_empty, "UNIT-BITCHAT-SPLIT-010", "Null and empty inputs give one bare chunk") {
    auto a = splitAll(nullptr, nullptr, 99);
    CHECK(a.size() == 1u && a[0] == "<> ");
    auto b = splitAll("x", "", 99);
    CHECK(b.size() == 1u && b[0] == "<x> ");
}
TEST(bitchat_split_spaces, "UNIT-BITCHAT-SPLIT-011", "Leading and repeated spaces never make empty chunks") {
    std::string body = "   ";
    for (int i = 0; i < 20; i++) body += "abcdefgh      ";
    auto chunks = splitAll("f", body.c_str(), 40);
    for (auto& c : chunks) {
        CHECK(c.size() <= 40u);
        CHECK(!pieceOf(c).empty());
    }
}
TEST(bitchat_split_floor, "UNIT-BITCHAT-SPLIT-012", "utf8Floor backs off to a code point boundary") {
    const char *s = "a\xE2\x82\xAC" "b";
    CHECK(BitchatTextSplitter::utf8Floor(s, 5, 2) == 1u);
    CHECK(BitchatTextSplitter::utf8Floor(s, 5, 3) == 1u);
    CHECK(BitchatTextSplitter::utf8Floor(s, 5, 4) == 4u);
    CHECK(BitchatTextSplitter::utf8Floor(s, 5, 9) == 5u);
}
