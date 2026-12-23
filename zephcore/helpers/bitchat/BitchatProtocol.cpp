/*
 * SPDX-License-Identifier: MIT
 * Bitchat packet codec. See BitchatProtocol.h.
 */

#include "BitchatProtocol.h"
#include "BitchatTextSplit.h"

#include <mesh/Utils.h>
#include <miniz_tinfl.h>

/* Largest compressed payload accepted on the wire */
#define BITCHAT_MAX_COMPRESSED_WIRE_PAYLOAD 2048

/* One inflater for every caller: all Bitchat work runs on the mesh thread. */
static tinfl_decompressor s_inflater;

/* ---------- duplicate cache ---------- */

void BitchatDuplicateCache::clear()
{
	memset(_cache, 0, sizeof(_cache));
	_next = 0;
}

uint32_t BitchatDuplicateCache::calculateHash(const BitchatMessage &msg)
{
	uint32_t hash = 2166136261u;
	for (int i = 0; i < BITCHAT_SENDER_ID_SIZE; i++) {
		hash ^= msg.senderId[i];
		hash *= 16777619u;
	}
	uint32_t ts = (uint32_t)(msg.timestamp / 1000);
	for (int i = 0; i < 4; i++) {
		hash ^= (ts >> (8 * i)) & 0xFF;
		hash *= 16777619u;
	}
	hash ^= msg.type;
	hash *= 16777619u;
	hash ^= msg.payloadLength & 0xFF;
	hash *= 16777619u;
	hash ^= (msg.payloadLength >> 8) & 0xFF;
	hash *= 16777619u;
	for (size_t i = 0; i < msg.payloadLength; i++) {
		hash ^= msg.payload[i];
		hash *= 16777619u;
	}
	return hash;
}

bool BitchatDuplicateCache::isDuplicate(const BitchatMessage &msg)
{
	uint32_t hash = calculateHash(msg);
	uint32_t ts = (uint32_t)(msg.timestamp / 1000);
	for (size_t i = 0; i < BITCHAT_DUPLICATE_CACHE_SIZE; i++) {
		if (_cache[i].timestamp == 0 || _cache[i].hash != hash) continue;
		int32_t diff = (int32_t)ts - (int32_t)_cache[i].timestamp;
		if (diff >= -5 && diff <= 5) return true;
	}
	addMessage(msg);
	return false;
}

void BitchatDuplicateCache::addMessage(const BitchatMessage &msg)
{
	_cache[_next].hash = calculateHash(msg);
	uint32_t ts = (uint32_t)(msg.timestamp / 1000);
	_cache[_next].timestamp = ts ? ts : 1;
	_next = (_next + 1) % BITCHAT_DUPLICATE_CACHE_SIZE;
}

/* ---------- inflate ---------- */

int BitchatProtocol::inflatePayload(const uint8_t *in, size_t inLen, uint8_t *out, size_t outCap,
				    uint8_t version)
{
	/* BinaryProtocol: original size prefix (2B BE for v1, 4B BE for v2+), then raw deflate */
	size_t prefixLen = (version >= BITCHAT_VERSION_2) ? 4 : 2;
	if (inLen <= prefixLen) return -1;
	uint32_t originalSize = (version >= BITCHAT_VERSION_2) ? readBE32(in) : readBE16(in);
	if (originalSize == 0 || originalSize > outCap) return -1;

	const uint8_t *src = in + prefixLen;
	size_t srcLen = inLen - prefixLen;
	static const mz_uint32 attempts[2] = {
		TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
		TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF | TINFL_FLAG_PARSE_ZLIB_HEADER,
	};
	for (int a = 0; a < 2; a++) {
		size_t inBytes = srcLen;
		size_t outBytes = outCap;
		tinfl_init(&s_inflater);
		tinfl_status st = tinfl_decompress(&s_inflater, src, &inBytes, out, out, &outBytes, attempts[a]);
		if (st == TINFL_STATUS_DONE && outBytes == originalSize) {
			return (int)outBytes;
		}
	}
	return -1;
}

/* ---------- parse / serialize ---------- */

int BitchatProtocol::frameLength(const uint8_t *data, size_t length)
{
	if (length < BITCHAT_HEADER_SIZE) return 0;
	uint8_t version = data[0];
	if (version < 1 || version > BITCHAT_VERSION_MAX) return -1;
	uint8_t flags = data[11];
	size_t header = BITCHAT_HEADER_SIZE;
	uint32_t payloadLen;
	if (version >= BITCHAT_VERSION_2) {
		if (length < BITCHAT_HEADER_SIZE_V2) return 0;
		payloadLen = ((uint32_t)data[12] << 24) | ((uint32_t)data[13] << 16) |
			     ((uint32_t)data[14] << 8) | data[15];
		header = BITCHAT_HEADER_SIZE_V2;
	} else {
		payloadLen = readBE16(&data[12]);
	}
	if (payloadLen > BITCHAT_MAX_COMPRESSED_WIRE_PAYLOAD) return -1;
	size_t need = header + BITCHAT_SENDER_ID_SIZE + payloadLen;
	if (flags & BITCHAT_FLAG_HAS_RECIPIENT) need += BITCHAT_RECIPIENT_ID_SIZE;
	if (flags & BITCHAT_FLAG_HAS_SIGNATURE) need += BITCHAT_SIGNATURE_SIZE;
	if (version >= BITCHAT_VERSION_2 && (flags & BITCHAT_FLAG_HAS_ROUTE)) {
		size_t routeAt = header + BITCHAT_SENDER_ID_SIZE +
				 ((flags & BITCHAT_FLAG_HAS_RECIPIENT) ? BITCHAT_RECIPIENT_ID_SIZE : 0);
		if (length <= routeAt) return (int)(routeAt + 1);
		need += 1 + (size_t)data[routeAt] * BITCHAT_SENDER_ID_SIZE;
	}
	return (int)need;
}

bool BitchatProtocol::parseMessage(const uint8_t *data, size_t length, BitchatMessage &msg)
{
	if (length < BITCHAT_HEADER_SIZE) return false;

	size_t offset = 0;
	msg.version = data[offset++];
	msg.type = data[offset++];
	msg.ttl = data[offset++];
	msg.timestamp = readBE64(&data[offset]);
	offset += 8;
	msg.flags = data[offset++];

	if (msg.version < 1 || msg.version > BITCHAT_VERSION_MAX) return false;

	uint32_t payloadLen;
	if (msg.version >= BITCHAT_VERSION_2) {
		if (length < BITCHAT_HEADER_SIZE_V2) return false;
		payloadLen = ((uint32_t)data[offset] << 24) | ((uint32_t)data[offset + 1] << 16) |
			     ((uint32_t)data[offset + 2] << 8) | (uint32_t)data[offset + 3];
		offset += 4;
	} else {
		payloadLen = readBE16(&data[offset]);
		offset += 2;
	}
	/* Compressed wire payloads may exceed the decoded cap; the inflated size is checked below */
	size_t maxPayload = msg.isCompressed() ? BITCHAT_MAX_COMPRESSED_WIRE_PAYLOAD : BITCHAT_MAX_PAYLOAD_SIZE;
	if (payloadLen > maxPayload) return false;
	msg.payloadLength = (uint16_t)payloadLen;
	msg.wirePayloadLength = msg.payloadLength;

	size_t expected = offset + BITCHAT_SENDER_ID_SIZE + payloadLen;
	if (msg.hasRecipient()) expected += BITCHAT_RECIPIENT_ID_SIZE;
	if (msg.hasSignature()) expected += BITCHAT_SIGNATURE_SIZE;
	if (length < expected) return false;

	memcpy(msg.senderId, &data[offset], BITCHAT_SENDER_ID_SIZE);
	offset += BITCHAT_SENDER_ID_SIZE;

	memset(msg.recipientId, 0, BITCHAT_RECIPIENT_ID_SIZE);
	if (msg.hasRecipient()) {
		memcpy(msg.recipientId, &data[offset], BITCHAT_RECIPIENT_ID_SIZE);
		offset += BITCHAT_RECIPIENT_ID_SIZE;
	}

	/* v2 source route: 1-byte hop count + count * 8-byte peer IDs; not used by the bridge */
	if (msg.version >= BITCHAT_VERSION_2 && (msg.flags & BITCHAT_FLAG_HAS_ROUTE)) {
		if (offset >= length) return false;
		size_t routeBytes = 1 + (size_t)data[offset] * BITCHAT_SENDER_ID_SIZE;
		if (length < expected + routeBytes) return false;
		offset += routeBytes;
	}

	memset(msg.payload, 0, sizeof(msg.payload));
	if (payloadLen > 0) {
		/* Fragments may inherit the compressed flag but carry raw bytes */
		bool isFragment = msg.type == BITCHAT_MSG_FRAGMENT || msg.type == BITCHAT_MSG_FRAGMENT_NEW;
		if (msg.isCompressed() && !isFragment) {
			int n = inflatePayload(&data[offset], payloadLen, msg.payload, sizeof(msg.payload), msg.version);
			if (n < 0) return false;
			msg.payloadLength = (uint16_t)n;
			msg.flags &= ~BITCHAT_FLAG_IS_COMPRESSED;
		} else {
			if (payloadLen > sizeof(msg.payload)) return false;
			memcpy(msg.payload, &data[offset], payloadLen);
		}
		offset += payloadLen;
	}

	memset(msg.signature, 0, BITCHAT_SIGNATURE_SIZE);
	if (msg.hasSignature()) {
		memcpy(msg.signature, &data[offset], BITCHAT_SIGNATURE_SIZE);
	}
	return true;
}

size_t BitchatProtocol::serializeMessage(const BitchatMessage &msg, uint8_t *buffer, size_t maxLength)
{
	size_t required = BITCHAT_HEADER_SIZE + BITCHAT_SENDER_ID_SIZE +
			  (msg.hasRecipient() ? BITCHAT_RECIPIENT_ID_SIZE : 0) + msg.payloadLength +
			  (msg.hasSignature() ? BITCHAT_SIGNATURE_SIZE : 0);
	if (maxLength < required) return 0;

	size_t offset = 0;
	buffer[offset++] = BITCHAT_VERSION;
	buffer[offset++] = msg.type;
	buffer[offset++] = msg.ttl;
	writeBE64(&buffer[offset], msg.timestamp);
	offset += 8;
	/* v1 has no route; the payload we hold is the decoded one */
	buffer[offset++] = msg.flags & ~BITCHAT_FLAG_HAS_ROUTE;
	writeBE16(&buffer[offset], msg.payloadLength);
	offset += 2;
	memcpy(&buffer[offset], msg.senderId, BITCHAT_SENDER_ID_SIZE);
	offset += BITCHAT_SENDER_ID_SIZE;
	if (msg.hasRecipient()) {
		memcpy(&buffer[offset], msg.recipientId, BITCHAT_RECIPIENT_ID_SIZE);
		offset += BITCHAT_RECIPIENT_ID_SIZE;
	}
	if (msg.payloadLength > 0) {
		memcpy(&buffer[offset], msg.payload, msg.payloadLength);
		offset += msg.payloadLength;
	}
	if (msg.hasSignature()) {
		memcpy(&buffer[offset], msg.signature, BITCHAT_SIGNATURE_SIZE);
		offset += BITCHAT_SIGNATURE_SIZE;
	}
	return offset;
}

bool BitchatProtocol::validateMessage(const BitchatMessage &msg)
{
	if (msg.version < 1 || msg.version > BITCHAT_VERSION_MAX) return false;

	switch (msg.type) {
	case BITCHAT_MSG_ANNOUNCE:
	case BITCHAT_MSG_MESSAGE:
	case BITCHAT_MSG_LEAVE:
	case BITCHAT_MSG_IDENTITY:
	case BITCHAT_MSG_CHANNEL:
	case BITCHAT_MSG_PING:
	case BITCHAT_MSG_PONG:
	case BITCHAT_MSG_NOISE_HANDSHAKE:
	case BITCHAT_MSG_NOISE_ENCRYPTED:
	case BITCHAT_MSG_FRAGMENT_NEW:
	case BITCHAT_MSG_REQUEST_SYNC:
	case BITCHAT_MSG_FILE_TRANSFER:
	case BITCHAT_MSG_FRAGMENT:
		break;
	default:
		/* VOICE_FRAME, VIDEO_FRAME, ANNOUNCE_V2, the courier acks and unknown
		 * types are never bridged */
		return false;
	}

	if (msg.payloadLength > BITCHAT_MAX_PAYLOAD_SIZE) return false;

	for (int i = 0; i < BITCHAT_SENDER_ID_SIZE; i++) {
		if (msg.senderId[i] != 0) return true;
	}
	return false;
}

void BitchatProtocol::computePacketId(const BitchatMessage &msg, uint8_t outId16[16])
{
	uint8_t head[1 + BITCHAT_SENDER_ID_SIZE + 8];
	head[0] = msg.type;
	memcpy(&head[1], msg.senderId, BITCHAT_SENDER_ID_SIZE);
	writeBE64(&head[1 + BITCHAT_SENDER_ID_SIZE], msg.timestamp);
	mesh::Utils::sha256(outId16, 16, head, (int)sizeof(head), msg.payload, msg.payloadLength);
}

size_t BitchatProtocol::applyPKCS7Padding(uint8_t *buffer, size_t dataLen, size_t capacity)
{
	static const size_t blocks[] = {256, 512, 1024, 2048};
	size_t target = dataLen;
	for (size_t i = 0; i < sizeof(blocks) / sizeof(blocks[0]); i++) {
		if (dataLen + 16 <= blocks[i]) {
			target = blocks[i];
			break;
		}
	}
	if (dataLen >= target || target > capacity) return dataLen;
	size_t pad = target - dataLen;
	if (pad > 255) return dataLen;  /* PKCS#7 encodes the length in one byte */
	memset(buffer + dataLen, (int)pad, pad);
	return target;
}

size_t BitchatProtocol::signingPreimage(const BitchatMessage &msg, uint8_t *buffer, size_t maxLength)
{
	size_t len = serializeMessage(msg, buffer, maxLength);
	if (len == 0) return 0;
	if (msg.hasSignature()) len -= BITCHAT_SIGNATURE_SIZE;
	buffer[2] = 0;  /* TTL = SYNC_TTL_HOPS */
	buffer[11] &= ~(BITCHAT_FLAG_HAS_SIGNATURE | BITCHAT_FLAG_IS_RSR);
	return applyPKCS7Padding(buffer, len, maxLength);
}

/* ---------- announce ---------- */

void BitchatProtocol::createAnnounce(BitchatMessage &msg, uint64_t senderId, const char *nickname,
				     const uint8_t *noisePublicKey, const uint8_t *signingPublicKey,
				     uint64_t timestamp, uint8_t ttl)
{
	msg.version = BITCHAT_VERSION;
	msg.type = BITCHAT_MSG_ANNOUNCE;
	msg.ttl = ttl;
	msg.timestamp = timestamp;
	msg.flags = 0;
	msg.setSenderId64(senderId);
	memset(msg.recipientId, 0, sizeof(msg.recipientId));

	/* Nickname is cut to 13 bytes, so the signed announce is at most 83 + 86 bytes */
	size_t n = 0;
	if (nickname != nullptr && nickname[0] != '\0') {
		char nick[BITCHAT_MAX_ANNOUNCE_NICK + 1];
		BitchatTextSplitter::copyUtf8(nick, sizeof(nick), nickname, strlen(nickname));
		size_t nickLen = strlen(nick);
		msg.payload[n++] = BITCHAT_TLV_NICKNAME;
		msg.payload[n++] = (uint8_t)nickLen;
		memcpy(&msg.payload[n], nick, nickLen);
		n += nickLen;
	}
	if (noisePublicKey != nullptr) {
		msg.payload[n++] = BITCHAT_TLV_NOISE_PUBKEY;
		msg.payload[n++] = 32;
		memcpy(&msg.payload[n], noisePublicKey, 32);
		n += 32;
	}
	if (signingPublicKey != nullptr) {
		msg.payload[n++] = BITCHAT_TLV_ED25519_PUBKEY;
		msg.payload[n++] = 32;
		memcpy(&msg.payload[n], signingPublicKey, 32);
		n += 32;
	}
	msg.payloadLength = (uint16_t)n;
	msg.wirePayloadLength = msg.payloadLength;
}

const uint8_t *BitchatProtocol::findTLV(const uint8_t *payload, size_t len, uint8_t type, uint8_t *outLen)
{
	size_t off = 0;
	while (off + 2 <= len) {
		uint8_t t = payload[off];
		uint8_t l = payload[off + 1];
		off += 2;
		if (off + l > len) return nullptr;
		if (t == type) {
			*outLen = l;
			return &payload[off];
		}
		off += l;
	}
	return nullptr;
}

bool BitchatProtocol::readRequestSyncTypes(const uint8_t *payload, size_t len, uint64_t *outTypes)
{
	/* RequestSyncPacket TLV: [type:1][length:2 BE][value] */
	size_t off = 0;
	while (payload != nullptr && off + 3 <= len) {
		uint8_t t = payload[off];
		uint16_t l = readBE16(&payload[off + 1]);
		off += 3;
		if (off + l > len) return false;
		if (t == 0x04 && l >= 1 && l <= 8) {
			uint64_t v = 0;
			for (uint16_t i = 0; i < l; i++) v |= (uint64_t)payload[off + i] << (8 * i);
			*outTypes = v;
			return true;
		}
		off += l;
	}
	return false;
}

bool BitchatProtocol::syncTypesInclude(uint64_t types, uint8_t msgType)
{
	int bit;
	switch (msgType) {
	case BITCHAT_MSG_ANNOUNCE:      bit = 0; break;
	case BITCHAT_MSG_MESSAGE:       bit = 1; break;
	case BITCHAT_MSG_LEAVE:         bit = 2; break;
	case BITCHAT_MSG_FRAGMENT_NEW:  bit = 5; break;
	case BITCHAT_MSG_FILE_TRANSFER: bit = 7; break;
	default: return false;
	}
	return ((types >> bit) & 1ULL) != 0;
}

void BitchatProtocol::markSyncReplay(uint8_t *wire, size_t len)
{
	if (wire == nullptr || len < BITCHAT_HEADER_SIZE) return;
	wire[2] = 0;                     /* TTL: SYNC_TTL_HOPS */
	wire[11] |= BITCHAT_FLAG_IS_RSR; /* flags byte, same offset in v1 and v2 */
}

uint64_t BitchatProtocol::derivePeerId(const uint8_t noisePublicKey[32])
{
	uint8_t hash[8];
	mesh::Utils::sha256(hash, sizeof(hash), noisePublicKey, 32);
	return BitchatMessage::readLE64(hash);
}
