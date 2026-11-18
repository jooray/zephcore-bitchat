# Bitchat bridge

The Bitchat bridge relays the MeshCore `#mesh` channel to and from [Bitchat](https://bitchat.app) phones over
Bluetooth LE. A Bitchat user posting in the public chat next to the node is heard on `#mesh` across the LoRa mesh,
and `#mesh` messages show up in Bitchat. It is a port of the bridge in the Arduino fork
[MeshCore-BitChat](https://github.com/jooray/MeshCore-BitChat) (`src/helpers/bitchat/`) to ZephCore.

Status: **builds and passes host tests; not run on hardware yet.** See [Verification](#verification).

## Using it

It is a companion build option. The bridge takes over Bluetooth, so the MeshCore app connects over USB (or the
board's UART), and Bitchat phones connect over BLE:

```bash
west build -b rak4631 zephcore --pristine -- -DEXTRA_CONF_FILE="boards/common/bitchat.conf"
```

- Add `#mesh` as a hashtag channel in the MeshCore app (key `SHA256("#mesh")[0:16]` =
  `5b664cde0b08b220612113db980650f3`). The node only decrypts channels it has, so without it nothing from the mesh
  reaches Bitchat. The bridge sends to `#mesh` either way.
- Bitchat does not pair. If a phone was paired with this node as a MeshCore companion before, remove that pairing.
- Bitchat users appear on MeshCore as `📱 nick: text`. MeshCore users appear in Bitchat as one peer, the node,
  posting `<sender> text`.
- The node's time matters: the apps drop announces more than 10 minutes (Android) or 2 minutes (iOS) off. Set the
  time from the MeshCore app, or keep a Bitchat phone near the node: the bridge takes its clock from a phone's
  announce (see Timestamps below).
- The BLE name is the node name at boot (printable ASCII). Renaming takes effect after a reboot.

## What was ported

| Fork (Arduino) | ZephCore |
|---|---|
| `BitchatProtocol.{h,cpp}` | `helpers/bitchat/BitchatProtocol.{h,cpp}`: codec, signing preimage, packet ID, announce TLVs, duplicate cache |
| `BitchatTextSplit.h`, `BitchatTimeSync.h` | `helpers/bitchat/`, unchanged |
| `miniz_tinfl.{h,c}` (miniz 3.1.0) | `lib/miniz/miniz_tinfl.{h,c}`, cut to `tinfl_decompress()`, no allocation |
| `BitchatBridge.{h,cpp}` | `helpers/bitchat/BitchatBridge.{h,cpp}`, platform-free behind `BitchatLink` and `BitchatMeshPort` |
| `nrf52/BitchatBLEService`, ESP32 `BitchatBLEService` | `adapters/ble/BitchatBLE.{h,cpp}` (Zephyr host, every SoC) |
| `MyMesh::onChannelMessageRecv` hook | `CompanionMesh::onChannelMessageRecv` → `BitchatBridge::onMeshChannelMessage` |
| own `createGroupDatagram` + `sendFlood` | `CompanionBitchatPort` → `BaseChatMesh::sendGroupMessage` (flood scope applies) |
| `test_bitchat_split`, `test_bitchat_time_sync` | `tests/unit/bitchat_split_tests.cpp`, `bitchat_timesync_tests.cpp` |

Arduino, ESP32-ROM and NRF52 branches are gone. Crypto is ZephCore's: Monocypher Ed25519 for signing and
verifying, `crypto_eddsa_to_x25519` for the noise key (the fork used ref10 `fe_*`), `mesh::Utils::sha256` (PSA) for
the peer ID and packet ID. Every buffer is static; nothing uses the heap.

### Threading

The mesh is single-threaded. The BT RX thread copies each characteristic write into a 4-slot single-producer ring
and posts `MESH_EVENT_BITCHAT`; a CCC subscription does the same. On the mesh thread, `main_companion.cpp` feeds the
packets to `BitchatBridge`, runs its `loop()` and arms a one-shot timer for `msUntilNextWork()` (next relay, part,
paced message or announce), so nothing polls. Notifications are queued (8 packets) to the system work queue, where
`bt_gatt_notify()` cannot block; a packet that finds no ATT buffer for 2 s is dropped.

## Bitchat protocol baseline

The behavioural spec is the fork's "Bitchat Protocol Baseline" (cross-checked 2026-11-12 against bitchat-android
v2.2.0 and bitchat iOS v1.8.0). Per the porting brief it was re-verified on 2026-11-18 with no changes; this port did
not re-check the apps itself. `BITCHAT_MAX_PUBLIC_PAYLOAD` stays **99**.

| Area | Behaviour (as in the fork unless noted) |
|------|------------------------------------------|
| Packet version | Emits v1 (14-byte header); parses v1 and v2, skipping the v2 source route. |
| Peer ID | First 8 bytes of SHA-256 of the noise static key, little-endian. |
| Noise static key | Curve25519 key mapped from the node's Ed25519 identity. No Noise handshake, so no DMs. |
| Announce TLVs | `0x01` nickname (cut to 13 bytes), `0x02` noise key, `0x03` Ed25519 key. Unknown TLVs skipped. |
| Signing | Ed25519 over the PKCS#7-padded v1 encoding with TTL 0, the signature omitted and the signature and RSR flags cleared. |
| iOS signature check | MeshCore → Bitchat payloads are at most 99 bytes (iOS re-compresses 100+ byte payloads before verifying). Announces are at most 83 bytes. |
| Padding | Decoding accepts trailing wire padding; the signing representation is padded. |
| TTL | Outgoing packets use TTL 7. |
| Timestamps | Bitchat time, else the RTC if not before the firmware build date, else the build date. Taken only from announces heard directly (TTL 7), after the duplicate check; an untrusted clock takes the first one, otherwise it must be signed by the key it carries with the matching peer ID. ±60 s ignored, later time from one verified peer, earlier only when two verified peers agree within 10 minutes. **ZephCore:** the MeshCore RTC is set only when it was before the build date or set by the bridge, and only forward (the fork also stepped it back). |
| Sender rate | MeshCore → Bitchat is queued and released under the app's buckets with a margin: burst 6 then 1 per 11 s, 18 chars/s, 1 link per 33 s. Each 99-byte part is one queue entry; the queue holds 12 parts (`CONFIG_ZEPHCORE_BITCHAT_TX_QUEUE_SLOTS`; the fork used 12 on nRF52, 32 on ESP32). A message that does not fit whole is dropped. Timestamps are taken at release. |
| Payload caps | Sent messages are uncompressed and unfragmented, ≤ 99 bytes. |
| REQUEST_SYNC | Requests for another peer are ignored. Cached packets go back with TTL 0 to every subscribed phone. **ZephCore:** the received wire bytes are replayed, not a re-encoding of the decoded packet (a compressed or v2 packet now reaches the requester as its sender signed it). Packets over 256 bytes are not cached. |
| Ignored types | `FILE_TRANSFER`, `VOICE_FRAME` (0x29), 0x2A/0x2B, `ANNOUNCE_V2` (0x2C), `VIDEO_FRAME` (0x2D) and unknown types are never bridged. |

## Differences from the fork

- **BLE**: the companion NUS service is not built in a Bitchat image (`CONFIG_ZEPHCORE_COMPANION_BLE=n`): the fork's
  ESP32 "shared mode" (Bitchat service on the companion's BLE server) is not ported, because ZephyrBLE assumes a
  single, paired connection and drops unpaired links after 15 s. For the same reason **the scan response carries the
  node name, not the NUS UUID**: there is no NUS service to advertise. The fork's standalone mode is what is ported.
- **Inflate everywhere**: compressed and fragmented Bitchat messages are accepted on nRF52 too (the fork rejected
  them there for lack of heap). The inflater is static (8.4 KB).
- **Mesh text limit**: Bitchat → MeshCore text goes through `sendGroupMessage`, which caps `sender: text` at 160
  bytes (the fork built its own packet up to 184). Nicknames are cut to 31 bytes, parts to fit, so nothing is
  truncated by the mesh layer.
- **Part count**: the fork computed the number of `[i/n]` parts from the length and then cut at spaces, which could
  silently drop the end of a long message; the port computes the cut points first.
- **Fragments**: a fragment set must arrive in order; a repeated index is ignored and a gap abandons the set (the
  fork appended in arrival order and miscounted repeats).
- **Announces**: sent when a phone subscribes, then every 4 s until it has written anything and every 15 s after.
  Without a subscriber nothing is announced (the fork notified into the void every 4 s).
- **Relay timing**: the 0–3 s multi-bridge delay, 4 relay slots, 15 s between parts and the 8-part cap are as in
  the fork.

## Limits

- Only `#mesh`; DMs and other channels are not bridged. MeshCore nodes are not individual Bitchat peers.
- The MeshCore app cannot use BLE on a Bitchat image; use USB or UART. The UI's BLE toggle does nothing.
- One write is one Bitchat packet (≤ 514 bytes, the apps request MTU 517). Prepared (long) writes are refused.
- Reads of the characteristic return an empty value (the apps only write and subscribe).
- Decoded payloads over 1024 bytes (`CONFIG_ZEPHCORE_BITCHAT_MAX_PAYLOAD`) and fragment sets beyond 2 at once are
  dropped.
- REQUEST_SYNC replies go to every subscribed phone (no per-connection send), as in the fork.
- Not a repeater feature: companion role only.

## Memory

Static RAM and flash from the build reports (`west build`, 2026-11-18), companion role, against the same tree
without `bitchat.conf`:

| Board | Flash | RAM |
|---|---|---|
| rak4631 (nRF52840) | +11,120 B (418,128 B, 60.0%) | +29,824 B (245,664 B, 93.7% of 256 KB) |
| wio_tracker_l1 (nRF52840, display UI) | +11,088 B (483,036 B, 69.8%) | +29,824 B (255,648 B, 97.5% of 256 KB) |
| heltec_wifi_lora32_v4 (ESP32-S3, WiFi companion) | `.text` +8,680 B | DRAM +33,096 B (332,504 B, 83.3%) |
| xiao_esp32s3 (ESP32-S3, WiFi companion) | `.text` +8,588 B | DRAM +33,112 B (327,664 B, 82.1%) |

On the ESP32-S3 the build report's FLASH line barely moves (−160 B on both boards), so the table gives the `.text`
growth from `xtensa-espressif_esp32s3_zephyr-elf-size` instead.

On rak4631 the bridge's own RAM is about 31 KB: bridge state 10.4 KB (history 2.2 KB, two fragment buffers 2.3 KB,
relay and part queues 2.5 KB, TX queue 1.2 KB, peer and duplicate caches 2 KB), inflater 8.4 KB, three packet
buffers 3.4 KB, RX ring and TX queue 4.1 KB. Three connections and MTU 517 add about 9 KB of Bluetooth buffers; the
NUS transport's queues it replaces give back 9 KB. wio_tracker_l1 is left with 6.5 KB of RAM: lowering
`CONFIG_ZEPHCORE_BITCHAT_MAX_PAYLOAD` or `CONFIG_BT_MAX_CONN` buys room there.

## Verification

- **Host tests** (`python3 tests/run.py run --profile quick`): 44 Bitchat cases, all passing, 162 native cases in
  total (172 passing with the 10 harness tests); the Bitchat cases also pass under ASan/UBSan (macOS clang). They cover the fork's split and clock-policy
  tests, v1/v2 decode and encode against hand-written bytes, the signing preimage, a signed announce checked the
  way the apps check it (peer ID from the noise key, signature by the announced key), raw and zlib inflate with
  fixed and dynamic Huffman blocks, the packet ID, and the bridge against a scripted mesh and link: relay delay
  and timestamp, filters and echo suppression, long messages in parts, pacing, REQUEST_SYNC with GCS filters,
  clock adoption, fragments, announces and PING. Expected values were produced independently of the code
  (hand-written layouts; Python `hashlib`, `zlib` and integer arithmetic for digests, deflate streams and the
  Edwards-to-Montgomery map), and RFC 8032 test keys play the phones.
- **Builds**: rak4631, wio_tracker_l1, heltec_wifi_lora32_v4 and xiao_esp32s3 with `bitchat.conf`; the default
  rak4631 companion still builds.
- **Not verified**: nothing has run on hardware. Not tested with real Bitchat apps: discovery from the
  advertisement, MTU 517 negotiation, several phones at once, notification delivery under load, iOS. ESP32 light
  sleep (`powersaving on`) with Bitchat links was not considered (ZephyrBLE holds a sleep guard until a link is
  encrypted; Bitchat links never are). The GCS filter decoder is ported as is from the fork and only tested
  against filters the test builds itself, not against filters from the apps.
