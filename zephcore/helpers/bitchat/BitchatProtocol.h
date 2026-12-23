/*
 * SPDX-License-Identifier: MIT
 * Bitchat v1/v2 binary packet format (parse, serialize, signing preimage,
 * packet ID, announce TLVs, raw-deflate payloads). Ported from the
 * MeshCore-BitChat fork; behaviour is pinned by docs/bitchat-bridge.md.
 */

#pragma once

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#define BITCHAT_HEADER_SIZE 14     /* v1: version type ttl timestamp(8) flags payloadLength(2) */
#define BITCHAT_HEADER_SIZE_V2 16  /* v2: payloadLength is 4 bytes */
#define BITCHAT_SIGNATURE_SIZE 64
#define BITCHAT_VERSION 1          /* version we emit */
#define BITCHAT_VERSION_2 2
#define BITCHAT_VERSION_MAX 2      /* highest version we parse */
#define BITCHAT_SENDER_ID_SIZE 8
#define BITCHAT_RECIPIENT_ID_SIZE 8

/* Largest decoded payload kept in a BitchatMessage */
#ifdef CONFIG_ZEPHCORE_BITCHAT_MAX_PAYLOAD
#define BITCHAT_MAX_PAYLOAD_SIZE CONFIG_ZEPHCORE_BITCHAT_MAX_PAYLOAD
#else
#define BITCHAT_MAX_PAYLOAD_SIZE 1024
#endif

#define BITCHAT_SERVICE_UUID "F47B5E2D-4A9E-4C5A-9B3F-8E1D2C3A4B5C"
#define BITCHAT_CHARACTERISTIC_UUID "A1B2C3D4-E5F6-4A5B-8C9D-0E1F2A3B4C5D"

#define BITCHAT_DUPLICATE_CACHE_SIZE 100

enum BitchatMessageType : uint8_t {
	BITCHAT_MSG_ANNOUNCE = 0x01,
	BITCHAT_MSG_MESSAGE = 0x02,
	BITCHAT_MSG_LEAVE = 0x03,
	BITCHAT_MSG_IDENTITY = 0x04,
	BITCHAT_MSG_CHANNEL = 0x05,
	BITCHAT_MSG_PING = 0x06,
	BITCHAT_MSG_PONG = 0x07,
	BITCHAT_MSG_NOISE_HANDSHAKE = 0x10,
	BITCHAT_MSG_NOISE_ENCRYPTED = 0x11,
	BITCHAT_MSG_FRAGMENT_NEW = 0x20,
	BITCHAT_MSG_REQUEST_SYNC = 0x21,
	BITCHAT_MSG_FILE_TRANSFER = 0x22,
	BITCHAT_MSG_VOICE_FRAME = 0x29,   /* ephemeral push-to-talk frame, never gossiped */
	BITCHAT_MSG_COURIER_ACK_A = 0x2A, /* reserved by iOS for courier spray acks */
	BITCHAT_MSG_COURIER_ACK_B = 0x2B,
	BITCHAT_MSG_ANNOUNCE_V2 = 0x2C,   /* iOS identity-free presence, not emitted yet */
	BITCHAT_MSG_VIDEO_FRAME = 0x2D,   /* live video frame (iOS PR #1827) */
	BITCHAT_MSG_FRAGMENT = 0xFF
};

#define BITCHAT_FLAG_HAS_RECIPIENT 0x01
#define BITCHAT_FLAG_HAS_SIGNATURE 0x02
#define BITCHAT_FLAG_IS_COMPRESSED 0x04
#define BITCHAT_FLAG_HAS_ROUTE     0x08  /* v2+: source route follows recipientID */
#define BITCHAT_FLAG_IS_RSR        0x10  /* iOS; cleared in the signing preimage */

#define BITCHAT_TLV_NICKNAME 0x01
#define BITCHAT_MAX_ANNOUNCE_NICK 13  /* bytes, cut on a code point */
#define BITCHAT_TLV_NOISE_PUBKEY 0x02
#define BITCHAT_TLV_ED25519_PUBKEY 0x03

struct BitchatMessage {
	uint8_t version;
	uint8_t type;
	uint8_t ttl;
	uint64_t timestamp;          /* ms since epoch */
	uint8_t flags;
	uint16_t payloadLength;
	uint16_t wirePayloadLength;  /* payload length on the wire, before inflate */
	uint8_t senderId[BITCHAT_SENDER_ID_SIZE];
	uint8_t recipientId[BITCHAT_RECIPIENT_ID_SIZE];
	uint8_t payload[BITCHAT_MAX_PAYLOAD_SIZE];
	uint8_t signature[BITCHAT_SIGNATURE_SIZE];

	void clear() { memset(this, 0, sizeof(*this)); version = BITCHAT_VERSION; }

	bool hasRecipient() const { return (flags & BITCHAT_FLAG_HAS_RECIPIENT) != 0; }
	bool hasSignature() const { return (flags & BITCHAT_FLAG_HAS_SIGNATURE) != 0; }
	bool isCompressed() const { return (flags & BITCHAT_FLAG_IS_COMPRESSED) != 0; }

	void setHasRecipient(bool v) { flags = v ? (flags | BITCHAT_FLAG_HAS_RECIPIENT) : (flags & ~BITCHAT_FLAG_HAS_RECIPIENT); }
	void setHasSignature(bool v) { flags = v ? (flags | BITCHAT_FLAG_HAS_SIGNATURE) : (flags & ~BITCHAT_FLAG_HAS_SIGNATURE); }

	/* IDs are little-endian on the wire */
	uint64_t getSenderId64() const { return readLE64(senderId); }
	void setSenderId64(uint64_t id) { writeLE64(senderId, id); }
	uint64_t getRecipientId64() const { return readLE64(recipientId); }
	void setRecipientId64(uint64_t id) { writeLE64(recipientId, id); }

	static uint64_t readLE64(const uint8_t *p)
	{
		uint64_t v = 0;
		for (int i = 0; i < 8; i++) v |= (uint64_t)p[i] << (i * 8);
		return v;
	}
	static void writeLE64(uint8_t *p, uint64_t v)
	{
		for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (i * 8));
	}
};

/* Recently seen packets (FNV-1a over sender, second, type, length, first 16
 * payload bytes), +-5 s timestamp tolerance. */
class BitchatDuplicateCache {
public:
	BitchatDuplicateCache() { clear(); }
	/* true if seen; otherwise records it */
	bool isDuplicate(const BitchatMessage &msg);
	void addMessage(const BitchatMessage &msg);
	void clear();

private:
	struct Entry {
		uint32_t hash;
		uint32_t timestamp;  /* seconds; 0 = empty slot */
	};
	Entry _cache[BITCHAT_DUPLICATE_CACHE_SIZE];
	size_t _next;

	static uint32_t calculateHash(const BitchatMessage &msg);
};

class BitchatProtocol {
public:
	/* Parse (and inflate a compressed, non-fragment payload). Trailing bytes are ignored. */
	static bool parseMessage(const uint8_t *data, size_t length, BitchatMessage &msg);

	/* v1 encoding with the current payload. 0 if it does not fit. */
	static size_t serializeMessage(const BitchatMessage &msg, uint8_t *buffer, size_t maxLength);

	/* Known, bridgeable v1 type with a non-zero sender (after parse, v2 is accepted too). */
	static bool validateMessage(const BitchatMessage &msg);

	/* Bytes a packet needs before it can be parsed: 0 = header incomplete,
	 * -1 = not a Bitchat packet, else the minimum total length. */
	static int frameLength(const uint8_t *data, size_t length);

	/* SHA-256(type | senderId | timestamp_BE | payload)[0:16], as Android's packet ID */
	static void computePacketId(const BitchatMessage &msg, uint8_t outId16[16]);

	/* Signing preimage (toBinaryDataForSigning): v1 encoding with TTL 0, no
	 * signature, signature and RSR flags cleared, PKCS#7-padded.
	 * Returns its length, 0 if it does not fit. */
	static size_t signingPreimage(const BitchatMessage &msg, uint8_t *buffer, size_t maxLength);

	/* PKCS#7 padding to the next of 256/512/1024/2048 with 16 bytes of slack */
	static size_t applyPKCS7Padding(uint8_t *buffer, size_t dataLen, size_t capacity);

	/* ANNOUNCE with nickname (cut to 13 bytes), noise key and signing key TLVs */
	static void createAnnounce(BitchatMessage &msg, uint64_t senderId, const char *nickname,
				   const uint8_t *noisePublicKey, const uint8_t *signingPublicKey,
				   uint64_t timestamp, uint8_t ttl);

	/* Find a TLV in an announce payload; returns its value or nullptr */
	static const uint8_t *findTLV(const uint8_t *payload, size_t len, uint8_t type, uint8_t *outLen);

	/* REQUEST_SYNC TLV 0x04: the packet types one sync round asks for, a little-endian
	 * bitfield of 1..8 bytes. False when the request has no valid types TLV, which means
	 * "all types" (apps before 2026-12). */
	static bool readRequestSyncTypes(const uint8_t *payload, size_t len, uint64_t *outTypes);
	/* True if the types bitfield covers msgType (the apps' SyncTypeFlags bit table) */
	static bool syncTypesInclude(uint64_t types, uint8_t msgType);
	/* Turn cached wire bytes into a REQUEST_SYNC reply in place: TTL 0 and the
	 * request-sync-response flag, without which iOS drops a packet older than its
	 * 2-minute live window. Both are outside the signature. */
	static void markSyncReplay(uint8_t *wire, size_t len);

	/* Inflate [original size (2B BE for v1, 4B BE for v2+)][raw deflate, or zlib] into out.
	 * Returns the length, -1 on error. */
	static int inflatePayload(const uint8_t *in, size_t inLen, uint8_t *out, size_t outCap,
				  uint8_t version = BITCHAT_VERSION);

	/* peerID = first 8 bytes of SHA-256(noise static key), little-endian */
	static uint64_t derivePeerId(const uint8_t noisePublicKey[32]);

	static uint16_t readBE16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
	static uint32_t readBE32(const uint8_t *p)
	{
		return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
		       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
	}
	static uint64_t readBE64(const uint8_t *p)
	{
		uint64_t v = 0;
		for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
		return v;
	}
	static void writeBE16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
	static void writeBE64(uint8_t *p, uint64_t v)
	{
		for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (56 - 8 * i));
	}
};
