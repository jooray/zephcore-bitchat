/*
 * SPDX-License-Identifier: MIT
 * Bitchat <-> MeshCore #mesh bridge (ported from the MeshCore-BitChat fork).
 *
 * Platform-free: the BLE link and the mesh are reached through BitchatLink and
 * BitchatMeshPort. Every entry point runs on the mesh thread. Behaviour follows
 * the "Bitchat Protocol Baseline" in docs/bitchat-bridge.md.
 */

#pragma once

#include "BitchatProtocol.h"
#include "BitchatTimeSync.h"
#include "BitchatTextSplit.h"

#include <mesh/Identity.h>
#include <mesh/Mesh.h>

#ifdef CONFIG_ZEPHCORE_BITCHAT_TX_QUEUE_SLOTS
#define BITCHAT_TX_QUEUE_SIZE CONFIG_ZEPHCORE_BITCHAT_TX_QUEUE_SLOTS
#else
#define BITCHAT_TX_QUEUE_SIZE 12
#endif
#ifdef CONFIG_ZEPHCORE_BITCHAT_HISTORY_SLOTS
#define BITCHAT_HISTORY_SLOTS CONFIG_ZEPHCORE_BITCHAT_HISTORY_SLOTS
#else
#define BITCHAT_HISTORY_SLOTS 8
#endif
#define BITCHAT_HISTORY_SLOT_SIZE 256
#ifdef CONFIG_ZEPHCORE_BITCHAT_FRAGMENT_BUFFERS
#define BITCHAT_FRAGMENT_BUFFERS CONFIG_ZEPHCORE_BITCHAT_FRAGMENT_BUFFERS
#else
#define BITCHAT_FRAGMENT_BUFFERS 2
#endif
/* A reassembled packet: header, IDs, payload and signature */
#define BITCHAT_REASSEMBLY_SIZE (BITCHAT_MAX_PAYLOAD_SIZE + 128)

/* #mesh channel key: SHA256("#mesh")[0:16] */
extern const uint8_t BITCHAT_MESH_CHANNEL_KEY[16];

/* The mesh side, implemented by the companion role */
class BitchatMeshPort {
public:
	virtual ~BitchatMeshPort() {}
	virtual uint64_t uptimeMs() = 0;
	virtual uint32_t rtcNow() = 0;
	virtual void rtcSet(uint32_t secs) = 0;
	/* Flood "<sender>: <text>" on the channel (BaseChatMesh::sendGroupMessage) */
	virtual bool sendChannelText(mesh::GroupChannel &channel, uint32_t timestamp,
				     const char *sender, const char *text) = 0;
	virtual uint32_t random(uint32_t max) = 0;
};

/* The BLE side: one GATT characteristic, notified to every subscribed phone */
class BitchatLink {
public:
	virtual ~BitchatLink() {}
	/* Notify the packet to every subscribed client it fits; false if none took it */
	virtual bool broadcast(const uint8_t *data, size_t len) = 0;
	virtual bool hasSubscriber() = 0;
};

class BitchatBridge {
public:
	/* Bitchat time and splits */
	static const uint8_t DEFAULT_TTL = 7;  /* the apps' MESSAGE_TTL_HOPS */
	static const uint32_t ANNOUNCE_INTERVAL_MS = 4000;            /* subscribed, not heard yet */
	static const uint32_t ANNOUNCE_INTERVAL_CONNECTED_MS = 15000;  /* the phone has written */
	static const uint32_t MESSAGE_EXPIRY_MS = 300000;
	static const uint32_t FRAGMENT_TIMEOUT_MS = 10000;
	static const uint32_t TIME_SYNC_VERIFY_INTERVAL_MS = 10000;

	/* Bitchat -> MeshCore */
	static const size_t MAX_PENDING_RELAYS = 4;
	static const uint32_t MAX_RELAY_DELAY_MS = 3000;
	static const size_t MAX_RELAY_CONTENT_SIZE = 256;
	static const size_t MAX_MESSAGE_PARTS = 8;
	static const size_t MAX_PENDING_PARTS = 8;
	static const uint32_t PART_SEND_DELAY_MS = 15000;
	static const size_t MESH_CHUNK_SIZE = 120;
	static const size_t MAX_NICK_LEN = 31;
	static const size_t MESH_TEXT_MAX = 160;  /* BaseChatMesh MAX_TEXT_LEN */

	/* MeshCore -> Bitchat pacing (bitchat-android SpamFilterConfig with a margin) */
	static const uint32_t TX_MSG_COST = 11000;
	static const uint32_t TX_MSG_CAPACITY = 6 * TX_MSG_COST;
	static const uint32_t TX_CHAR_COST = 1000;
	static const uint32_t TX_CHAR_REFILL_PER_MS = 18;
	static const uint32_t TX_CHAR_CAPACITY = 1200 * TX_CHAR_COST;
	static const uint32_t TX_LINK_COST = 33000;
	static const uint32_t TX_LINK_CAPACITY = 2 * TX_LINK_COST;

	BitchatBridge(BitchatMeshPort &port, BitchatLink &link, const mesh::LocalIdentity &identity,
		      const char *nodeName, uint32_t buildEpoch);

	void begin();

	/* A packet written by a phone (one complete Bitchat packet) */
	void onLinkPacket(const uint8_t *data, size_t len);
	/* A phone subscribed to notifications */
	void onClientSubscribed();
	/* CompanionMesh::onChannelMessageRecv: text is "<sender>: <message>" */
	void onMeshChannelMessage(const mesh::GroupChannel &channel, uint32_t timestamp, const char *text);

	/* Run what is due */
	void loop();
	/* ms until loop() has work, UINT32_MAX for none */
	uint32_t msUntilNextWork();

	uint64_t getPeerId() const { return _peerId; }
	const uint8_t *getNoisePublicKey() const { return _noisePublicKey; }
	const mesh::GroupChannel &getMeshChannel() const { return _meshChannel; }
	uint64_t getCurrentTimeMs();
	bool isTimeSynced() const { return _timeSynced; }

	uint32_t getMessagesRelayed() const { return _messagesRelayed; }
	uint32_t getDuplicatesDropped() const { return _duplicatesDropped; }
	uint32_t getTxDropped() const { return _txDropped; }
	size_t getTxQueued() const { return _txCount; }

	static size_t countCodePoints(const char *text);
	static size_t countLinks(const char *text);

private:
	struct PeerInfo {
		uint64_t peerId;
		char nickname[16];
		uint32_t seenMs;
		bool valid;
	};
	struct CachedPacket {
		uint8_t packetId[16];
		uint64_t timestamp;
		uint32_t addedMs;
		uint16_t len;
		uint8_t wire[BITCHAT_HISTORY_SLOT_SIZE];
	};
	struct FragmentBuffer {
		uint64_t senderId;
		uint8_t fragmentId[8];
		uint16_t totalFragments;
		uint16_t receivedCount;
		uint16_t receivedMask;
		uint32_t startMs;
		size_t dataLen;
		bool active;
		uint8_t data[BITCHAT_REASSEMBLY_SIZE];
	};
	struct PendingRelay {
		char senderNick[MAX_NICK_LEN + 1];
		char content[MAX_RELAY_CONTENT_SIZE];
		uint32_t bitchatTimestamp;
		uint32_t sendAtMs;
		bool valid;
	};
	struct PendingPart {
		char senderNick[MAX_NICK_LEN + 1];
		char text[MESH_CHUNK_SIZE + 8];
		uint32_t originalTimestamp;
	};
	struct GCSFilter {
		uint8_t p;
		uint32_t m;
		const uint8_t *data;
		size_t dataLen;
		uint64_t sinceTimestamp;
		bool hasSince;
		bool mightContain(const uint8_t *packetId16) const;
	};

	BitchatMeshPort &_port;
	BitchatLink &_link;
	const mesh::LocalIdentity &_identity;
	const char *_nodeName;
	uint32_t _buildEpoch;

	uint64_t _peerId;
	uint8_t _noisePublicKey[32];
	mesh::GroupChannel _meshChannel;

	bool _pendingAnnounce;
	bool _clientHeard;
	uint32_t _lastAnnounceMs;
	bool _hasReassembled;

	/* Time */
	int64_t _timeOffset;      /* add to uptime ms for Unix ms */
	bool _timeSynced;
	bool _timeSyncVerified;
	bool _rtcSetByBridge;
	uint64_t _bootTimestamp;  /* first synced time; older MESSAGEs are stale history */
	uint32_t _lastVerifyMs;
	bool _verifiedOnce;
	BitchatTimeSyncPolicy _timePolicy;

	uint32_t _messagesRelayed;
	uint32_t _duplicatesDropped;

	BitchatDuplicateCache _dupCache;
	PeerInfo _peers[32];
	CachedPacket _history[BITCHAT_HISTORY_SLOTS];
	size_t _historyHead;
	FragmentBuffer _fragments[BITCHAT_FRAGMENT_BUFFERS];
	PendingRelay _relays[MAX_PENDING_RELAYS];
	PendingPart _parts[MAX_PENDING_PARTS];
	size_t _partsHead;
	size_t _partsCount;
	uint32_t _lastPartSentMs;

	/* MeshCore -> Bitchat pacing */
	char _txQueue[BITCHAT_TX_QUEUE_SIZE][BITCHAT_MAX_PUBLIC_PAYLOAD + 1];
	size_t _txHead;
	size_t _txCount;
	uint32_t _txMsgTokens;
	uint32_t _txCharTokens;
	uint32_t _txLinkTokens;
	uint32_t _txLastRefillMs;
	uint32_t _txDropped;
	uint64_t _lastTxTimestamp;

	uint32_t nowMs() { return (uint32_t)_port.uptimeMs(); }

	void processMessage(const BitchatMessage &msg, const uint8_t *raw, size_t rawLen);
	void processReassembled();
	void handleChannelText(const BitchatMessage &msg, const uint8_t *raw, size_t rawLen);
	void handleAnnounce(const BitchatMessage &msg);
	void handleRequestSync(const BitchatMessage &msg);
	void handleFragment(const BitchatMessage &msg);
	void sendPong(const BitchatMessage &ping);

	bool parseMessageTLV(const uint8_t *payload, size_t len, char *nick, size_t nickCap,
			     char *content, size_t contentCap, char *channel, size_t channelCap);
	static bool parseGCSFilter(const uint8_t *payload, size_t len, GCSFilter &out);
	void addToHistory(const BitchatMessage &msg, const uint8_t *raw, size_t rawLen);
	void expireHistory(uint32_t now);

	void cachePeer(uint64_t peerId, const char *nickname);
	void evictPeer(uint64_t peerId);
	const char *lookupPeerNickname(uint64_t peerId);

	/* Bitchat -> MeshCore */
	void queueRelay(const char *nick, const char *content, uint32_t bitchatTimestamp);
	void processPendingRelays();
	void relayToMesh(const char *nick, const char *text, uint32_t originalTimestamp);
	void sendSingleToMesh(const char *nick, const char *text, uint32_t originalTimestamp);
	void processPendingParts();

	/* MeshCore -> Bitchat */
	void enqueueOutbound(const char *sender, const char *text);
	void refillBuckets(uint32_t now);
	void processOutboundQueue();
	void sendTextToBitchat(const char *text);

	/* Clock */
	bool isPlausibleEpoch(uint32_t secs) const;
	BitchatTimeSyncPolicy::Trust clockTrust();
	void onDirectAnnounceTime(const BitchatMessage &msg);
	void adoptTime(uint64_t packetTimestamp, bool verified);

	void sendAnnounce(uint8_t ttl = DEFAULT_TTL);
	void signMessage(BitchatMessage &msg);
	bool broadcast(const BitchatMessage &msg);
};
