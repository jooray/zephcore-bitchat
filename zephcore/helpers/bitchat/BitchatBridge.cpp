/*
 * SPDX-License-Identifier: MIT
 * Bitchat <-> MeshCore #mesh bridge. See BitchatBridge.h and docs/bitchat-bridge.md.
 */

#include "BitchatBridge.h"

#include <mesh/Utils.h>
#include <monocypher.h>
#include <zephyr/logging/log.h>
#include <stdio.h>
#include <strings.h>

LOG_MODULE_REGISTER(zephcore_bitchat, CONFIG_ZEPHCORE_MAIN_LOG_LEVEL);

const uint8_t BITCHAT_MESH_CHANNEL_KEY[16] = {
	0x5b, 0x66, 0x4c, 0xde, 0x0b, 0x08, 0xb2, 0x20,
	0x61, 0x21, 0x13, 0xdb, 0x98, 0x06, 0x50, 0xf3
};

#define BITCHAT_PHONE_PREFIX "\xF0\x9F\x93\xB1"  /* U+1F4F1, marks Bitchat senders on MeshCore */
#define GCS_TLV_P     0x01
#define GCS_TLV_M     0x02
#define GCS_TLV_DATA  0x03
#define GCS_TLV_SINCE 0x05
#define GCS_MAX_P     32
#define GCS_MAX_DATA  1024

/* Scratch shared by the bridge's mesh-thread entry points (never re-entered) */
static BitchatMessage s_msg;          /* packet being received or built */
static uint8_t s_reassembledRaw[BITCHAT_REASSEMBLY_SIZE];  /* completed fragment set, parsed in loop() */
static size_t s_reassembledLen;
static uint8_t s_wire[512];           /* encode / signing preimage */
static char s_nick[64];
static char s_content[BITCHAT_MAX_PAYLOAD_SIZE + 1];
static char s_channel[32];

BitchatBridge::BitchatBridge(BitchatMeshPort &port, BitchatLink &link, const mesh::LocalIdentity &identity,
			     const char *nodeName, uint32_t buildEpoch)
	: _port(port), _link(link), _identity(identity), _nodeName(nodeName), _buildEpoch(buildEpoch),
	  _peerId(0), _pendingAnnounce(false), _clientHeard(false), _lastAnnounceMs(0), _hasReassembled(false),
	  _timeOffset(0), _timeSynced(false), _timeSyncVerified(false), _rtcSetByBridge(false),
	  _bootTimestamp(0), _lastVerifyMs(0), _verifiedOnce(false), _messagesRelayed(0), _duplicatesDropped(0),
	  _historyHead(0), _partsHead(0), _partsCount(0), _lastPartSentMs(0), _txHead(0), _txCount(0),
	  _txMsgTokens(TX_MSG_CAPACITY), _txCharTokens(TX_CHAR_CAPACITY), _txLinkTokens(TX_LINK_CAPACITY),
	  _txLastRefillMs(0), _txDropped(0), _lastTxTimestamp(0)
{
	memset(_noisePublicKey, 0, sizeof(_noisePublicKey));
	memset(&_meshChannel, 0, sizeof(_meshChannel));
	memset(_peers, 0, sizeof(_peers));
	memset(_history, 0, sizeof(_history));
	memset(_fragments, 0, sizeof(_fragments));
	memset(_relays, 0, sizeof(_relays));
	memset(_parts, 0, sizeof(_parts));
	memset(_txQueue, 0, sizeof(_txQueue));
}

void BitchatBridge::begin()
{
	/* Noise static key = the Ed25519 identity mapped to Curve25519; the peer ID is bound to it */
	crypto_eddsa_to_x25519(_noisePublicKey, _identity.pub_key);
	_peerId = BitchatProtocol::derivePeerId(_noisePublicKey);

	memset(&_meshChannel, 0, sizeof(_meshChannel));
	memcpy(_meshChannel.secret, BITCHAT_MESH_CHANNEL_KEY, sizeof(BITCHAT_MESH_CHANNEL_KEY));
	mesh::Utils::sha256(_meshChannel.hash, sizeof(_meshChannel.hash), BITCHAT_MESH_CHANNEL_KEY,
			    sizeof(BITCHAT_MESH_CHANNEL_KEY));

	_txLastRefillMs = nowMs();
	LOG_INF("bridge up, peer %08x%08x", (unsigned)(_peerId >> 32), (unsigned)_peerId);
}

/* ========== scheduling ========== */

void BitchatBridge::loop()
{
	uint32_t now = nowMs();

	processPendingRelays();
	processPendingParts();
	processOutboundQueue();

	processReassembled();

	if (!_link.hasSubscriber()) {
		_clientHeard = false;
		_pendingAnnounce = false;
		return;
	}
	uint32_t interval = _clientHeard ? ANNOUNCE_INTERVAL_CONNECTED_MS : ANNOUNCE_INTERVAL_MS;
	if (_pendingAnnounce || (uint32_t)(now - _lastAnnounceMs) >= interval) {
		_pendingAnnounce = false;
		expireHistory(now);
		sendAnnounce();
		_lastAnnounceMs = now;
	}
}

uint32_t BitchatBridge::msUntilNextWork()
{
	uint32_t now = nowMs();
	uint32_t wait = UINT32_MAX;
	if (_hasReassembled || _pendingAnnounce) return 0;

	for (size_t i = 0; i < MAX_PENDING_RELAYS; i++) {
		if (!_relays[i].valid) continue;
		int32_t d = (int32_t)(_relays[i].sendAtMs - now);
		uint32_t w = d > 0 ? (uint32_t)d : 0;
		if (w < wait) wait = w;
	}
	if (_partsCount > 0) {
		uint32_t elapsed = now - _lastPartSentMs;
		uint32_t w = elapsed >= PART_SEND_DELAY_MS ? 0 : PART_SEND_DELAY_MS - elapsed;
		if (w < wait) wait = w;
	}
	if (_txCount > 0) {
		/* Time until every bucket holds what the head entry costs */
		refillBuckets(now);
		const char *text = _txQueue[_txHead];
		uint32_t charCost = (uint32_t)countCodePoints(text) * TX_CHAR_COST;
		uint32_t linkCost = (uint32_t)countLinks(text) * TX_LINK_COST;
		if (charCost > TX_CHAR_CAPACITY) charCost = TX_CHAR_CAPACITY;
		if (linkCost > TX_LINK_CAPACITY) linkCost = TX_LINK_CAPACITY;
		uint32_t w = 0;
		if (_txMsgTokens < TX_MSG_COST) w = TX_MSG_COST - _txMsgTokens;
		if (_txCharTokens < charCost) {
			uint32_t c = (charCost - _txCharTokens + TX_CHAR_REFILL_PER_MS - 1) / TX_CHAR_REFILL_PER_MS;
			if (c > w) w = c;
		}
		if (_txLinkTokens < linkCost && linkCost - _txLinkTokens > w) w = linkCost - _txLinkTokens;
		if (w < wait) wait = w;
	}
	if (_link.hasSubscriber()) {
		uint32_t interval = _clientHeard ? ANNOUNCE_INTERVAL_CONNECTED_MS : ANNOUNCE_INTERVAL_MS;
		uint32_t elapsed = now - _lastAnnounceMs;
		uint32_t w = elapsed >= interval ? 0 : interval - elapsed;
		if (w < wait) wait = w;
	}
	return wait;
}

/* ========== BLE input ========== */

void BitchatBridge::onClientSubscribed()
{
	_pendingAnnounce = true;
}

void BitchatBridge::onLinkPacket(const uint8_t *data, size_t len)
{
	_clientHeard = true;
	if (!BitchatProtocol::parseMessage(data, len, s_msg)) {
		LOG_DBG("unparseable packet (%u bytes)", (unsigned)len);
		return;
	}
	if (!BitchatProtocol::validateMessage(s_msg)) {
		LOG_DBG("dropped type 0x%02x", s_msg.type);
		return;
	}
	int frame = BitchatProtocol::frameLength(data, len);
	size_t rawLen = (frame > 0 && (size_t)frame <= len) ? (size_t)frame : len;
	processMessage(s_msg, data, rawLen);
	processReassembled();
}

void BitchatBridge::processReassembled()
{
	if (!_hasReassembled) return;
	_hasReassembled = false;
	/* Runs after the last fragment's own processing, with s_msg free again. A
	 * reassembled fragment is not reassembled further. */
	if (!BitchatProtocol::parseMessage(s_reassembledRaw, s_reassembledLen, s_msg) ||
	    !BitchatProtocol::validateMessage(s_msg) ||
	    s_msg.type == BITCHAT_MSG_FRAGMENT || s_msg.type == BITCHAT_MSG_FRAGMENT_NEW) {
		return;
	}
	int frame = BitchatProtocol::frameLength(s_reassembledRaw, s_reassembledLen);
	if (frame > 0 && (size_t)frame < s_reassembledLen) s_reassembledLen = (size_t)frame;
	processMessage(s_msg, s_reassembledRaw, s_reassembledLen);
}

void BitchatBridge::processMessage(const BitchatMessage &msg, const uint8_t *raw, size_t rawLen)
{
	if (_dupCache.isDuplicate(msg)) {
		_duplicatesDropped++;
		return;
	}

	/* Messages older than the first sync are history replayed after a reboot */
	if (_timeSynced && _bootTimestamp > 0 && msg.timestamp > 0 &&
	    msg.type == BITCHAT_MSG_MESSAGE && msg.timestamp < _bootTimestamp) {
		return;
	}

	switch (msg.type) {
	case BITCHAT_MSG_MESSAGE:
		handleChannelText(msg, raw, rawLen);
		break;
	case BITCHAT_MSG_ANNOUNCE:
		handleAnnounce(msg);
		break;
	case BITCHAT_MSG_LEAVE:
		evictPeer(msg.getSenderId64());
		break;
	case BITCHAT_MSG_PING:
		sendPong(msg);
		break;
	case BITCHAT_MSG_FRAGMENT_NEW:
	case BITCHAT_MSG_FRAGMENT:
		handleFragment(msg);
		break;
	case BITCHAT_MSG_REQUEST_SYNC:
		handleRequestSync(msg);
		break;
	default:
		/* FILE_TRANSFER and the rest are not bridged; live media was dropped at validation */
		break;
	}
}

/* ========== MESSAGE: Bitchat -> MeshCore ========== */

bool BitchatBridge::parseMessageTLV(const uint8_t *payload, size_t len, char *nick, size_t nickCap,
				    char *content, size_t contentCap, char *channel, size_t channelCap)
{
	/* flags(1) timestamp(8) idLen(1) id senderLen(1) sender contentLen(2) content [optional fields] */
	if (len < 13) return false;
	nick[0] = content[0] = channel[0] = '\0';

	size_t off = 0;
	uint8_t flags = payload[off++];
	bool hasOriginalSender = flags & 0x04;
	bool hasRecipientNickname = flags & 0x08;
	bool hasSenderPeerID = flags & 0x10;
	bool hasMentions = flags & 0x20;
	bool hasChannel = flags & 0x40;
	bool isEncrypted = flags & 0x80;

	off += 8;
	uint8_t idLen = payload[off++];
	if (off + idLen > len) return false;
	off += idLen;
	if (off >= len) return false;
	uint8_t senderLen = payload[off++];
	if (off + senderLen > len) return false;
	size_t n = senderLen < nickCap ? senderLen : nickCap - 1;
	memcpy(nick, &payload[off], n);
	nick[n] = '\0';
	off += senderLen;

	if (off + 2 > len) return false;
	uint16_t contentLen = BitchatProtocol::readBE16(&payload[off]);
	off += 2;
	if (off + contentLen > len) return false;
	if (!isEncrypted) {
		n = contentLen < contentCap ? contentLen : contentCap - 1;
		memcpy(content, &payload[off], n);
		content[n] = '\0';
	}
	off += contentLen;

	const bool skip[3] = {hasOriginalSender, hasRecipientNickname, hasSenderPeerID};
	for (int i = 0; i < 3; i++) {
		if (skip[i]) {
			if (off >= len) return false;
			uint8_t l = payload[off++];
			if (off + l > len) return false;
			off += l;
		}
	}
	if (hasMentions) {
		if (off >= len) return false;
		uint8_t count = payload[off++];
		for (uint8_t i = 0; i < count; i++) {
			if (off >= len) return false;
			uint8_t l = payload[off++];
			if (off + l > len) return false;
			off += l;
		}
	}
	if (hasChannel) {
		if (off >= len) return false;
		uint8_t l = payload[off++];
		if (off + l > len) return false;
		n = l < channelCap ? l : channelCap - 1;
		memcpy(channel, &payload[off], n);
		channel[n] = '\0';
	}
	return nick[0] != '\0';
}

void BitchatBridge::handleChannelText(const BitchatMessage &msg, const uint8_t *raw, size_t rawLen)
{
	bool parsedAsTlv = parseMessageTLV(msg.payload, msg.payloadLength, s_nick, sizeof(s_nick),
					   s_content, sizeof(s_content), s_channel, sizeof(s_channel));
	if (!parsedAsTlv) {
		/* The apps send public messages as plain text: the channel is #mesh */
		if (msg.payloadLength == 0 || msg.payloadLength >= sizeof(s_content)) return;
		memcpy(s_content, msg.payload, msg.payloadLength);
		s_content[msg.payloadLength] = '\0';
		const char *cached = lookupPeerNickname(msg.getSenderId64());
		if (cached != nullptr) {
			snprintf(s_nick, sizeof(s_nick), "%s", cached);
		} else {
			snprintf(s_nick, sizeof(s_nick), "%04X", (unsigned)(msg.getSenderId64() & 0xFFFF));
		}
		strcpy(s_channel, "#mesh");
	}

	const char *chan = s_channel[0] == '#' ? s_channel + 1 : s_channel;
	if (strcmp(chan, "mesh") != 0) return;
	/* Drop encrypted or empty TLV messages rather than relaying a blank line */
	if (parsedAsTlv && (msg.hasRecipient() || s_content[0] == '\0')) return;
	/* "<name> text" is a MeshCore message another bridge relayed: do not echo it back */
	if (s_content[0] == '<') {
		const char *close = strchr(s_content, '>');
		if (close != nullptr && close[1] == ' ') return;
	}

	addToHistory(msg, raw, rawLen);
	queueRelay(s_nick, s_content, (uint32_t)(msg.timestamp / 1000ULL));
}

void BitchatBridge::queueRelay(const char *nick, const char *content, uint32_t bitchatTimestamp)
{
	/* Long messages are rare and distinctive: relay now, MeshCore dedup copes */
	if (strlen(content) >= MAX_RELAY_CONTENT_SIZE) {
		relayToMesh(nick, content, bitchatTimestamp);
		return;
	}
	/* Otherwise wait 0-3 s, so bridges hearing the same phone do not collide on air;
	 * the original timestamp makes their packets identical for MeshCore dedup */
	for (size_t i = 0; i < MAX_PENDING_RELAYS; i++) {
		PendingRelay &r = _relays[i];
		if (r.valid) continue;
		snprintf(r.senderNick, sizeof(r.senderNick), "%s", nick);
		snprintf(r.content, sizeof(r.content), "%s", content);
		r.bitchatTimestamp = bitchatTimestamp;
		r.sendAtMs = nowMs() + _port.random(MAX_RELAY_DELAY_MS);
		r.valid = true;
		return;
	}
	LOG_DBG("relay slots busy, message dropped");
}

void BitchatBridge::processPendingRelays()
{
	uint32_t now = nowMs();
	for (size_t i = 0; i < MAX_PENDING_RELAYS; i++) {
		PendingRelay &r = _relays[i];
		if (r.valid && (int32_t)(now - r.sendAtMs) >= 0) {
			r.valid = false;
			relayToMesh(r.senderNick, r.content, r.bitchatTimestamp);
		}
	}
}

/* Longest prefix of s within max bytes that ends on a code point */
static size_t utf8Prefix(const char *s, size_t max)
{
	return BitchatTextSplitter::utf8Floor(s, strlen(s), max);
}

void BitchatBridge::relayToMesh(const char *nickIn, const char *text, uint32_t originalTimestamp)
{
	char nick[MAX_NICK_LEN + 1];
	size_t nickLen = utf8Prefix(nickIn, MAX_NICK_LEN);
	memcpy(nick, nickIn, nickLen);
	nick[nickLen] = '\0';

	/* sendGroupMessage() keeps "<sender>: <text>" within MESH_TEXT_MAX bytes */
	size_t room = MESH_TEXT_MAX - (sizeof(BITCHAT_PHONE_PREFIX " ") - 1) - nickLen - 2;
	size_t single = room < MESH_CHUNK_SIZE ? room : MESH_CHUNK_SIZE;
	size_t chunkMax = room - 6 < MESH_CHUNK_SIZE ? room - 6 : MESH_CHUNK_SIZE;  /* "[i/n] " */

	size_t contentLen = strlen(text);
	if (contentLen <= single) {
		sendSingleToMesh(nick, text, originalTimestamp);
		return;
	}

	/* Cut points first, so the part count is exact: the last space in the second half of
	 * a chunk, else punctuation, else a code point boundary */
	size_t cuts[MAX_MESSAGE_PARTS + 1];
	size_t numParts = 0;
	size_t offset = 0;
	cuts[0] = 0;
	while (offset < contentLen && numParts < MAX_MESSAGE_PARTS) {
		size_t remaining = contentLen - offset;
		size_t chunkLen = remaining > chunkMax ? chunkMax : remaining;
		if (chunkLen < remaining) {
			size_t best = 0;
			for (size_t i = chunkLen; i > chunkLen / 2; i--) {
				if (text[offset + i - 1] == ' ' && ((uint8_t)text[offset + i] & 0xC0) != 0x80) {
					best = i;
					break;
				}
			}
			if (best == 0) {
				for (size_t i = chunkLen; i > chunkLen / 2; i--) {
					char c = text[offset + i - 1];
					if (strchr(".,!?;:-)]", c) != nullptr && ((uint8_t)text[offset + i] & 0xC0) != 0x80) {
						best = i;
						break;
					}
				}
			}
			if (best > 0) {
				chunkLen = best;
			} else {
				while (chunkLen > 0 && ((uint8_t)text[offset + chunkLen] & 0xC0) == 0x80) chunkLen--;
			}
		}
		if (chunkLen == 0) break;
		offset += chunkLen;
		cuts[++numParts] = offset;
	}
	if (offset < contentLen) {
		LOG_WRN("message of %u bytes cut to %u parts", (unsigned)contentLen, (unsigned)numParts);
	}

	/* Part 1 now, the rest PART_SEND_DELAY_MS apart from processPendingParts() */
	for (size_t part = 0; part < numParts; part++) {
		char chunk[MESH_CHUNK_SIZE + 8];
		snprintf(chunk, sizeof(chunk), "[%u/%u] %.*s", (unsigned)(part + 1), (unsigned)numParts,
			 (int)(cuts[part + 1] - cuts[part]), text + cuts[part]);
		if (part == 0) {
			sendSingleToMesh(nick, chunk, originalTimestamp);
			_lastPartSentMs = nowMs();
		} else if (_partsCount < MAX_PENDING_PARTS) {
			PendingPart &p = _parts[(_partsHead + _partsCount) % MAX_PENDING_PARTS];
			snprintf(p.senderNick, sizeof(p.senderNick), "%s", nick);
			snprintf(p.text, sizeof(p.text), "%s", chunk);
			p.originalTimestamp = originalTimestamp;
			_partsCount++;
		} else {
			LOG_DBG("parts queue full, part dropped");
		}
	}
}

void BitchatBridge::processPendingParts()
{
	if (_partsCount == 0) return;
	uint32_t now = nowMs();
	if (now - _lastPartSentMs < PART_SEND_DELAY_MS) return;
	PendingPart &p = _parts[_partsHead];
	sendSingleToMesh(p.senderNick, p.text, p.originalTimestamp);
	_partsHead = (_partsHead + 1) % MAX_PENDING_PARTS;
	_partsCount--;
	_lastPartSentMs = now;
}

void BitchatBridge::sendSingleToMesh(const char *nick, const char *text, uint32_t originalTimestamp)
{
	/* The original Bitchat timestamp makes every bridge's packet identical; an implausible
	 * one (0, > 1 min ahead, > 1 h old) falls back to the current time when the local clock
	 * is itself plausible. */
	uint32_t now = _timeSynced ? (uint32_t)(getCurrentTimeMs() / 1000ULL) : _port.rtcNow();
	uint32_t ts = originalTimestamp;
	if (_timeSynced || isPlausibleEpoch(now)) {
		if (ts == 0 || ts > now + 60 || (now > 3600 && ts < now - 3600)) ts = now;
	} else if (!isPlausibleEpoch(ts)) {
		ts = now;
	}

	char sender[sizeof(BITCHAT_PHONE_PREFIX " ") + MAX_NICK_LEN];
	snprintf(sender, sizeof(sender), BITCHAT_PHONE_PREFIX " %s", nick);
	if (_port.sendChannelText(_meshChannel, ts, sender, text)) {
		_messagesRelayed++;
	} else {
		LOG_WRN("mesh send failed (packet pool full?)");
	}
}

/* ========== ANNOUNCE, PING ========== */

void BitchatBridge::handleAnnounce(const BitchatMessage &msg)
{
	uint8_t len = 0;
	const uint8_t *nick = BitchatProtocol::findTLV(msg.payload, msg.payloadLength, BITCHAT_TLV_NICKNAME, &len);
	if (nick != nullptr && len > 0) {
		char name[16];
		BitchatTextSplitter::copyUtf8(name, sizeof(name), (const char *)nick, len);
		if (name[0] != '\0') cachePeer(msg.getSenderId64(), name);
	}
	/* Only an announce heard directly (TTL still at the apps' maximum) is fresh enough for the clock */
	if (msg.ttl == DEFAULT_TTL) {
		onDirectAnnounceTime(msg);
	}
}

void BitchatBridge::sendPong(const BitchatMessage &ping)
{
	uint64_t recipient = ping.getSenderId64();
	s_msg.clear();
	s_msg.type = BITCHAT_MSG_PONG;
	s_msg.ttl = 1;
	s_msg.timestamp = getCurrentTimeMs();
	s_msg.flags = BITCHAT_FLAG_HAS_RECIPIENT;
	s_msg.setSenderId64(_peerId);
	s_msg.setRecipientId64(recipient);
	broadcast(s_msg);
}

void BitchatBridge::cachePeer(uint64_t peerId, const char *nickname)
{
	const size_t count = sizeof(_peers) / sizeof(_peers[0]);
	uint32_t now = nowMs();
	size_t target = count;
	for (size_t i = 0; i < count && target == count; i++) {
		if (_peers[i].valid && _peers[i].peerId == peerId) target = i;
	}
	for (size_t i = 0; i < count && target == count; i++) {
		if (!_peers[i].valid) target = i;
	}
	if (target == count) {
		/* the peer heard longest ago makes room */
		target = 0;
		for (size_t i = 1; i < count; i++) {
			if (now - _peers[i].seenMs > now - _peers[target].seenMs) target = i;
		}
	}
	PeerInfo &p = _peers[target];
	p.peerId = peerId;
	snprintf(p.nickname, sizeof(p.nickname), "%s", nickname);
	p.seenMs = now;
	p.valid = true;
}

void BitchatBridge::evictPeer(uint64_t peerId)
{
	for (size_t i = 0; i < sizeof(_peers) / sizeof(_peers[0]); i++) {
		if (_peers[i].valid && _peers[i].peerId == peerId) {
			_peers[i].valid = false;
			return;
		}
	}
}

const char *BitchatBridge::lookupPeerNickname(uint64_t peerId)
{
	for (size_t i = 0; i < sizeof(_peers) / sizeof(_peers[0]); i++) {
		if (_peers[i].valid && _peers[i].peerId == peerId) return _peers[i].nickname;
	}
	return nullptr;
}

/* ========== REQUEST_SYNC ========== */

void BitchatBridge::addToHistory(const BitchatMessage &msg, const uint8_t *raw, size_t rawLen)
{
	if (rawLen > BITCHAT_HISTORY_SLOT_SIZE) {
		LOG_DBG("packet of %u bytes not kept for sync", (unsigned)rawLen);
		return;
	}
	CachedPacket &c = _history[_historyHead];
	BitchatProtocol::computePacketId(msg, c.packetId);
	c.timestamp = msg.timestamp;
	memcpy(c.wire, raw, rawLen);
	c.len = (uint16_t)rawLen;
	c.addedMs = nowMs();
	_historyHead = (_historyHead + 1) % BITCHAT_HISTORY_SLOTS;
}

void BitchatBridge::expireHistory(uint32_t now)
{
	for (size_t i = 0; i < BITCHAT_HISTORY_SLOTS; i++) {
		if (_history[i].len > 0 && now - _history[i].addedMs > MESSAGE_EXPIRY_MS) {
			_history[i].len = 0;
		}
	}
}

bool BitchatBridge::parseGCSFilter(const uint8_t *payload, size_t len, GCSFilter &out)
{
	/* RequestSyncPacket TLV: [type:1][length:2 BE][value]
	 * 0x01: P (1B, 1..32), 0x02: M (4B BE, > 1), 0x03: bitstream, 0x05: sinceTimestamp (8B BE). */
	out = GCSFilter{0, 0, nullptr, 0, 0, false};
	if (payload == nullptr || len < 3) return false;
	bool hasP = false, hasM = false, hasData = false;
	size_t off = 0;
	while (off + 3 <= len) {
		uint8_t type = payload[off++];
		uint16_t l = BitchatProtocol::readBE16(&payload[off]);
		off += 2;
		if (off + l > len) return false;
		if (type == GCS_TLV_P && l == 1) {
			out.p = payload[off];
			hasP = true;
		} else if (type == GCS_TLV_M && l == 4) {
			out.m = BitchatProtocol::readBE32(&payload[off]);
			hasM = true;
		} else if (type == GCS_TLV_DATA) {
			if (l > GCS_MAX_DATA) return false;
			out.data = &payload[off];
			out.dataLen = l;
			hasData = true;
		} else if (type == GCS_TLV_SINCE && l == 8) {
			out.sinceTimestamp = BitchatProtocol::readBE64(&payload[off]);
			out.hasSince = true;
		}
		off += l;
	}
	return hasP && hasM && hasData && out.p >= 1 && out.p <= GCS_MAX_P && out.m > 1;
}

bool BitchatBridge::GCSFilter::mightContain(const uint8_t *packetId16) const
{
	if (data == nullptr || p < 1 || p > GCS_MAX_P || m <= 1) return false;
	uint8_t digest[8];
	mesh::Utils::sha256(digest, sizeof(digest), packetId16, 16);
	uint64_t h64 = BitchatProtocol::readBE64(digest) & 0x7FFFFFFFFFFFFFFFULL;
	uint64_t target = h64 % (uint64_t)m;
	if (target == 0) target = 1;

	size_t bit = 0;
	size_t totalBits = dataLen * 8;
	uint64_t acc = 0;
	while (bit < totalBits) {
		uint64_t q = 0;
		for (;;) {
			if (bit >= totalBits) return false;
			int b = (data[bit / 8] >> (7 - (bit % 8))) & 1;
			bit++;
			if (b == 0) break;
			if (++q > m) return false;
		}
		if (bit + p > totalBits) return false;
		uint64_t r = 0;
		for (uint8_t k = 0; k < p; k++) {
			r = (r << 1) | ((uint64_t)(data[bit / 8] >> (7 - (bit % 8))) & 1ULL);
			bit++;
		}
		uint64_t x = (q << p) + r + 1;
		acc += x;
		if (acc >= (uint64_t)m) return false;
		if (acc == target) return true;
		if (acc > target) return false;
	}
	return false;
}

void BitchatBridge::handleRequestSync(const BitchatMessage &msg)
{
	/* Requests addressed to another peer are not ours (broadcast = all 0xFF) */
	if (msg.hasRecipient()) {
		uint64_t to = msg.getRecipientId64();
		if (to != _peerId && to != 0xFFFFFFFFFFFFFFFFULL) return;
	}

	uint32_t now = nowMs();
	GCSFilter filter;
	bool hasFilter = parseGCSFilter(msg.payload, msg.payloadLength, filter);
	expireHistory(now);

	/* The apps sync in rounds per packet type (TLV 0x04). The history holds only
	 * public messages, so it is replayed only for a round that asks for them, or
	 * for a request without the TLV. */
	uint64_t syncTypes = 0;
	bool replay = !BitchatProtocol::readRequestSyncTypes(msg.payload, msg.payloadLength, &syncTypes) ||
		      BitchatProtocol::syncTypesInclude(syncTypes, BITCHAT_MSG_MESSAGE);

	/* Cached packets go back as received, marked as a sync reply (TTL 0 and the
	 * RSR flag, as the apps' GossipSyncManager does). The link has no
	 * per-connection send: every subscriber gets them. Send our own ANNOUNCE
	 * AFTER the loop (sendAnnounce reuses s_msg, which backs msg/filter) at TTL 0
	 * (SYNC_TTL_HOPS): TTL 7 would re-trigger Android's
	 * DirectLinkAnnouncementPolicy -> scheduleInitialSyncToPeer() loop. */
	for (size_t i = 0; replay && i < BITCHAT_HISTORY_SLOTS; i++) {
		CachedPacket &c = _history[i];
		if (c.len == 0) continue;
		if (hasFilter && filter.hasSince && c.timestamp < filter.sinceTimestamp) continue;
		if (hasFilter && filter.mightContain(c.packetId)) continue;
		memcpy(s_wire, c.wire, c.len);
		BitchatProtocol::markSyncReplay(s_wire, c.len);
		_link.broadcast(s_wire, c.len);
	}
	sendAnnounce(0);
}

/* ========== fragments ========== */

void BitchatBridge::handleFragment(const BitchatMessage &msg)
{
	/* fragmentID(8) index(2 BE) total(2 BE) originalType(1) data */
	if (msg.payloadLength < 13) return;
	const uint8_t *fragId = msg.payload;
	uint16_t index = BitchatProtocol::readBE16(&msg.payload[8]);
	uint16_t total = BitchatProtocol::readBE16(&msg.payload[10]);
	uint64_t sender = msg.getSenderId64();
	if (sender == _peerId) return;
	if (total == 0 || total > 16 || index >= total) return;

	uint32_t now = nowMs();
	for (size_t i = 0; i < BITCHAT_FRAGMENT_BUFFERS; i++) {
		if (_fragments[i].active && now - _fragments[i].startMs > FRAGMENT_TIMEOUT_MS) {
			_fragments[i].active = false;
		}
	}

	FragmentBuffer *buf = nullptr;
	for (size_t i = 0; i < BITCHAT_FRAGMENT_BUFFERS; i++) {
		if (_fragments[i].active && _fragments[i].senderId == sender &&
		    memcmp(_fragments[i].fragmentId, fragId, 8) == 0) {
			buf = &_fragments[i];
			break;
		}
	}
	if (buf == nullptr) {
		if (index != 0) return;  /* missed the first fragment */
		for (size_t i = 0; i < BITCHAT_FRAGMENT_BUFFERS; i++) {
			if (!_fragments[i].active) {
				buf = &_fragments[i];
				break;
			}
		}
		if (buf == nullptr) {
			/* Pool full: start over rather than wedge */
			for (size_t i = 0; i < BITCHAT_FRAGMENT_BUFFERS; i++) _fragments[i].active = false;
			return;
		}
		buf->active = true;
		buf->senderId = sender;
		memcpy(buf->fragmentId, fragId, 8);
		buf->totalFragments = total;
		buf->receivedCount = 0;
		buf->receivedMask = 0;
		buf->dataLen = 0;
		buf->startMs = now;
	}

	size_t dataLen = msg.payloadLength - 13;
	if (dataLen == 0 || dataLen > 500) {
		buf->active = false;
		return;
	}
	/* Assembly appends: a repeat is ignored, a gap abandons the set */
	if (buf->receivedMask & (1u << index)) return;
	if (index != buf->receivedCount || buf->dataLen + dataLen > sizeof(buf->data)) {
		buf->active = false;
		return;
	}
	memcpy(&buf->data[buf->dataLen], &msg.payload[13], dataLen);
	buf->dataLen += dataLen;
	buf->receivedMask |= (uint16_t)(1u << index);
	buf->receivedCount++;

	if (buf->receivedCount < buf->totalFragments) return;
	buf->active = false;
	memcpy(s_reassembledRaw, buf->data, buf->dataLen);
	s_reassembledLen = buf->dataLen;
	_hasReassembled = true;  /* parsed and processed from loop(), not inside this call chain */
}

/* ========== MeshCore -> Bitchat ========== */

void BitchatBridge::onMeshChannelMessage(const mesh::GroupChannel &channel, uint32_t timestamp, const char *text)
{
	(void)timestamp;
	if (text == nullptr) return;
	if (memcmp(channel.secret, BITCHAT_MESH_CHANNEL_KEY, sizeof(BITCHAT_MESH_CHANNEL_KEY)) != 0) return;
	/* A message that came from Bitchat (phone prefix) is not sent back */
	if (strncmp(text, BITCHAT_PHONE_PREFIX, 4) == 0) return;

	/* MeshCore group text is "<sender>: <message>" */
	char sender[32];
	const char *body = text;
	const char *colon = strchr(text, ':');
	if (colon != nullptr && colon > text) {
		BitchatTextSplitter::copyUtf8(sender, sizeof(sender), text, (size_t)(colon - text));
		body = colon + 1;
		while (*body == ' ') body++;
	} else {
		strcpy(sender, "Unknown");
	}
	enqueueOutbound(sender, body);
}

size_t BitchatBridge::countCodePoints(const char *text)
{
	size_t n = 0;
	for (const uint8_t *p = (const uint8_t *)text; *p; p++) {
		if ((*p & 0xC0) != 0x80) n++;
	}
	return n;
}

static bool isLinkLabelChar(char c)
{
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-';
}

static bool isAsciiAlpha(char c)
{
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

/* s[0..len) is label(.label)*.tld[/...] with a TLD of 2+ letters */
static bool looksLikeBareDomain(const char *s, size_t len)
{
	size_t hostEnd = 0;
	while (hostEnd < len && s[hostEnd] != '/') hostEnd++;
	size_t lastDot = hostEnd, dots = 0, labelLen = 0;
	for (size_t i = 0; i < hostEnd; i++) {
		if (s[i] == '.') {
			if (labelLen == 0) return false;
			lastDot = i;
			dots++;
			labelLen = 0;
		} else if (isLinkLabelChar(s[i])) {
			labelLen++;
		} else {
			return false;
		}
	}
	if (dots == 0 || labelLen == 0 || hostEnd - lastDot - 1 < 2) return false;
	for (size_t i = lastDot + 1; i < hostEnd; i++) {
		if (!isAsciiAlpha(s[i])) return false;
	}
	return true;
}

/* Approximates bitchat-android's LinkCounter; over-counting only delays a message */
size_t BitchatBridge::countLinks(const char *text)
{
	size_t links = 0;
	const char *p = text;
	while (*p) {
		while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
		if (!*p) break;
		const char *tok = p;
		while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') p++;
		size_t len = (size_t)(p - tok);
		while (len > 0 && strchr("(<[\"'", *tok)) { tok++; len--; }
		while (len > 0 && strchr(".,;:!?)>]\"'", tok[len - 1])) len--;
		if (len == 0) continue;
		if ((len > 7 && strncasecmp(tok, "http://", 7) == 0) ||
		    (len > 8 && strncasecmp(tok, "https://", 8) == 0) ||
		    (len > 4 && strncasecmp(tok, "www.", 4) == 0)) {
			links++;
			continue;
		}
		if (memchr(tok, '@', len) != nullptr) continue;
		if (looksLikeBareDomain(tok, len)) links++;
	}
	return links;
}

void BitchatBridge::enqueueOutbound(const char *sender, const char *text)
{
	BitchatTextSplitter splitter(sender, text, BITCHAT_MAX_PUBLIC_PAYLOAD);
	size_t chunks = splitter.count();
	/* All parts or none: the newest message is dropped whole */
	if (chunks > BITCHAT_TX_QUEUE_SIZE - _txCount) {
		_txDropped++;
		LOG_WRN("Bitchat TX queue full, MeshCore message dropped (%u)", (unsigned)_txDropped);
		return;
	}
	for (size_t i = 0; i < chunks; i++) {
		char *slot = _txQueue[(_txHead + _txCount) % BITCHAT_TX_QUEUE_SIZE];
		splitter.next(slot);
		BitchatTextSplitter::dropInvalidUtf8(slot);
		_txCount++;
	}
	processOutboundQueue();
}

void BitchatBridge::refillBuckets(uint32_t now)
{
	uint32_t elapsed = now - _txLastRefillMs;
	_txLastRefillMs = now;
	if (elapsed > 120000) elapsed = 120000;  /* every bucket is full after 2 minutes */
	_txMsgTokens = _txMsgTokens + elapsed > TX_MSG_CAPACITY ? TX_MSG_CAPACITY : _txMsgTokens + elapsed;
	_txLinkTokens = _txLinkTokens + elapsed > TX_LINK_CAPACITY ? TX_LINK_CAPACITY : _txLinkTokens + elapsed;
	uint32_t chars = elapsed * TX_CHAR_REFILL_PER_MS;
	_txCharTokens = _txCharTokens + chars > TX_CHAR_CAPACITY ? TX_CHAR_CAPACITY : _txCharTokens + chars;
}

void BitchatBridge::processOutboundQueue()
{
	refillBuckets(nowMs());
	while (_txCount > 0) {
		const char *text = _txQueue[_txHead];
		uint32_t charCost = (uint32_t)countCodePoints(text) * TX_CHAR_COST;
		uint32_t linkCost = (uint32_t)countLinks(text) * TX_LINK_COST;
		if (charCost > TX_CHAR_CAPACITY) charCost = TX_CHAR_CAPACITY;
		if (linkCost > TX_LINK_CAPACITY) linkCost = TX_LINK_CAPACITY;
		if (_txMsgTokens < TX_MSG_COST || _txCharTokens < charCost || _txLinkTokens < linkCost) return;
		_txMsgTokens -= TX_MSG_COST;
		_txCharTokens -= charCost;
		_txLinkTokens -= linkCost;

		sendTextToBitchat(text);
		_txHead = (_txHead + 1) % BITCHAT_TX_QUEUE_SIZE;
		_txCount--;
	}
}

void BitchatBridge::sendTextToBitchat(const char *text)
{
	/* The timestamp is taken at release: the apps run their buckets on message time.
	 * Keep it strictly monotonic so multi-part chunks sent within one RTC second stay ordered. */
	uint64_t ts = getCurrentTimeMs();
	if (ts <= _lastTxTimestamp) ts = _lastTxTimestamp + 1;
	_lastTxTimestamp = ts;

	s_msg.clear();
	s_msg.type = BITCHAT_MSG_MESSAGE;
	s_msg.ttl = DEFAULT_TTL;
	s_msg.timestamp = ts;
	s_msg.setSenderId64(_peerId);
	size_t len = BitchatTextSplitter::utf8Floor(text, strlen(text), BITCHAT_MAX_PUBLIC_PAYLOAD);
	memcpy(s_msg.payload, text, len);
	s_msg.payloadLength = (uint16_t)len;
	s_msg.wirePayloadLength = (uint16_t)len;
	signMessage(s_msg);

	size_t wireLen = BitchatProtocol::serializeMessage(s_msg, s_wire, sizeof(s_wire));
	addToHistory(s_msg, s_wire, wireLen);
	/* Seen before it goes out, so a copy synced back from a phone is not relayed to LoRa */
	_dupCache.addMessage(s_msg);
	_link.broadcast(s_wire, wireLen);
}

/* ========== clock ========== */

bool BitchatBridge::isPlausibleEpoch(uint32_t secs) const
{
	return secs >= _buildEpoch && secs < 4102444800UL;  /* 2100-01-01 */
}

BitchatTimeSyncPolicy::Trust BitchatBridge::clockTrust()
{
	if (_timeSynced) {
		return _timeSyncVerified ? BitchatTimeSyncPolicy::CLOCK_TRUSTED : BitchatTimeSyncPolicy::CLOCK_WEAK;
	}
	return isPlausibleEpoch(_port.rtcNow()) ? BitchatTimeSyncPolicy::CLOCK_TRUSTED
						: BitchatTimeSyncPolicy::CLOCK_UNTRUSTED;
}

uint64_t BitchatBridge::getCurrentTimeMs()
{
	if (_timeSynced) {
		return (uint64_t)((int64_t)_port.uptimeMs() + _timeOffset);
	}
	uint32_t rtc = _port.rtcNow();
	if (isPlausibleEpoch(rtc)) {
		return (uint64_t)rtc * 1000ULL;
	}
	/* Build date: current apps reject our announces until a direct announce sets the clock */
	return (uint64_t)_buildEpoch * 1000ULL + _port.uptimeMs();
}

void BitchatBridge::adoptTime(uint64_t packetTimestamp, bool verified)
{
	_timeOffset = (int64_t)packetTimestamp - (int64_t)_port.uptimeMs();
	if (!_timeSynced) _bootTimestamp = packetTimestamp;
	/* Both limits were taken from the clock now being corrected. Left ahead of it they would
	 * drop every phone message and send every outgoing one with a time in the future. */
	if (_bootTimestamp > packetTimestamp) _bootTimestamp = packetTimestamp;
	if (_lastTxTimestamp > packetTimestamp) _lastTxTimestamp = packetTimestamp;
	_timeSynced = true;
	_timeSyncVerified = verified;

	/* The MeshCore RTC is set only when it was implausible or the bridge set it, and,
	 * as every ZephCore wall-clock path, only forward */
	uint32_t secs = (uint32_t)(packetTimestamp / 1000ULL);
	uint32_t rtcNow = _port.rtcNow();
	if ((!isPlausibleEpoch(rtcNow) || _rtcSetByBridge) && secs > rtcNow + 30) {
		_port.rtcSet(secs);
		_rtcSetByBridge = true;
		LOG_INF("RTC set from Bitchat: %u", (unsigned)secs);
	}
}

void BitchatBridge::onDirectAnnounceTime(const BitchatMessage &msg)
{
	const uint64_t MIN_VALID = 1704067200000ULL;  /* 2024-01-01 */
	const uint64_t MAX_VALID = 4102444800000ULL;  /* 2100-01-01 */
	if (msg.timestamp < MIN_VALID || msg.timestamp > MAX_VALID) return;

	uint64_t peer = msg.getSenderId64();
	uint32_t now = nowMs();
	BitchatTimeSyncPolicy::Trust trust = clockTrust();
	int64_t delta = (int64_t)msg.timestamp - (int64_t)getCurrentTimeMs();

	/* No app accepts a 1970 or seed clock: take any direct announce, verify afterwards */
	if (_timePolicy.shouldAdopt(trust, false, delta, peer, now)) {
		adoptTime(msg.timestamp, false);
		trust = clockTrust();
		delta = 0;
	}
	if (!BitchatTimeSyncPolicy::needsVerification(trust, delta)) return;
	/* At most one Ed25519 verify every 10 s; announces repeat every few seconds */
	if (_verifiedOnce && now - _lastVerifyMs < TIME_SYNC_VERIFY_INTERVAL_MS) return;

	/* Only a v1 packet that arrived uncompressed re-encodes to the signed bytes */
	if (msg.version != BITCHAT_VERSION || !msg.hasSignature() || msg.wirePayloadLength != msg.payloadLength) {
		return;
	}
	uint8_t len = 0;
	const uint8_t *noiseKey = BitchatProtocol::findTLV(msg.payload, msg.payloadLength, BITCHAT_TLV_NOISE_PUBKEY, &len);
	if (noiseKey == nullptr || len != 32) return;
	const uint8_t *signingKey = BitchatProtocol::findTLV(msg.payload, msg.payloadLength, BITCHAT_TLV_ED25519_PUBKEY, &len);
	if (signingKey == nullptr || len != 32) return;
	if (BitchatProtocol::derivePeerId(noiseKey) != peer) return;

	size_t preLen = BitchatProtocol::signingPreimage(msg, s_wire, sizeof(s_wire));
	if (preLen == 0) return;
	_verifiedOnce = true;
	_lastVerifyMs = now;
	mesh::Identity signer(signingKey);
	if (!signer.verify(msg.signature, s_wire, (int)preLen)) {
		LOG_DBG("announce signature invalid, not used for time");
		return;
	}
	trust = clockTrust();
	delta = (int64_t)msg.timestamp - (int64_t)getCurrentTimeMs();
	if (_timePolicy.shouldAdopt(trust, true, delta, peer, now)) {
		adoptTime(msg.timestamp, true);
	}
}

/* ========== sending ========== */

void BitchatBridge::signMessage(BitchatMessage &msg)
{
	/* Ed25519 over the PKCS#7-padded encoding with TTL 0 and no signature */
	msg.setHasSignature(false);
	size_t len = BitchatProtocol::signingPreimage(msg, s_wire, sizeof(s_wire));
	if (len > 0) {
		_identity.sign(msg.signature, s_wire, (int)len);
	}
	msg.setHasSignature(true);
}

bool BitchatBridge::broadcast(const BitchatMessage &msg)
{
	size_t len = BitchatProtocol::serializeMessage(msg, s_wire, sizeof(s_wire));
	return len > 0 && _link.broadcast(s_wire, len);
}

void BitchatBridge::sendAnnounce(uint8_t ttl)
{
	s_msg.clear();
	BitchatProtocol::createAnnounce(s_msg, _peerId, _nodeName, _noisePublicKey, _identity.pub_key,
					getCurrentTimeMs(), ttl);
	signMessage(s_msg);
	broadcast(s_msg);
}
