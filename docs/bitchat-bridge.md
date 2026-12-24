# Bitchat bridge

The Bitchat bridge relays the MeshCore `#mesh` channel to and from [Bitchat](https://bitchat.app) phones over
Bluetooth LE. A Bitchat user posting in the public chat next to the node is heard on `#mesh` across the LoRa mesh,
and `#mesh` messages show up in Bitchat. It is a port of the bridge in the Arduino fork
[MeshCore-BitChat](https://github.com/jooray/MeshCore-BitChat) (`src/helpers/bitchat/`) to ZephCore.

Status: **builds for all 35 release boards, passes host tests (350/350 + ASan), and verified on Heltec WSL3
(ESP32-S3) hardware.** See [Verification](#verification). Merging, building and releasing are in
[MAINTAINING-BITCHAT.md](MAINTAINING-BITCHAT.md).

## Using it

It is a companion build option. The bridge takes over Bluetooth, so the MeshCore app connects over USB (or the
board's UART), and Bitchat phones connect over BLE:

```bash
west build -b rak4631 zephcore --pristine -- -DEXTRA_CONF_FILE="boards/common/bitchat.conf"
```

- `#mesh` (`SHA256("#mesh")[0:16]` = `5b664cde0b08b220612113db980650f3`) is decrypted automatically for the bridge
  even if it has not been added in the MeshCore app. Add `#mesh` as a hashtag channel in the MeshCore app only if
  you also want to read or post `#mesh` messages there.
- **Region scope**: Bitchat → MeshCore relays can be scoped to a MeshCore region so they do not flood globally.
  Set `bitchat_region` via the companion custom-var command (e.g. `meshcli set bitchat_region eu`; leading `#` is
  optional, persisted in `prefs.json` as `bc_region`). When `bitchat_region` is empty, the bridge inherits the
  companion's configured default flood scope (if any), or floods unscoped.
- Bitchat does not pair. If a phone was paired with this node as a MeshCore companion before, remove that pairing.
- Bitchat users appear on MeshCore as `📱 nick: text`. MeshCore users appear in Bitchat as one peer, the node,
  posting `<sender> text`.
- The node's time matters: the apps drop announces more than 10 minutes (Android) or 2 minutes (iOS) off. Set the
  time from the MeshCore app, or keep a Bitchat phone near the node: the bridge takes its clock from a phone's
  announce (see Timestamps below).
- The BLE name is `ble.name` if set, else the node name, read at boot (printable ASCII). Renaming takes effect after
  a reboot. The name shown in Bitchat is the node name, cut to 13 bytes on a character boundary.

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

The behavioural spec is the fork's "Bitchat Protocol Baseline". Both bridges were last cross-checked on
**2026-12-24** against `permissionlesstech/bitchat-android` **v2.2.0** and main at `c6dd0845` (2026-12-23), and
`permissionlesstech/bitchat` (iOS) **v2.2.4** and main at `ac1d3978` (2026-12-23). The previous check was 2026-12-21
(Android main `718d26db`, iOS v2.2.3 and main `2088848b`). `BITCHAT_MAX_PUBLIC_PAYLOAD` stays **99**.

| Area | Behaviour (as in the fork unless noted) |
|------|------------------------------------------|
| Packet version | Emits v1 (14-byte header); parses v1 and v2, skipping the v2 source route. |
| Peer ID | First 8 bytes of SHA-256 of the noise static key, little-endian. |
| Noise static key | Curve25519 key mapped from the node's Ed25519 identity. No Noise handshake, so no DMs. |
| Announce TLVs | `0x01` nickname (cut to 13 bytes on a character boundary; iOS rejects an announce that is not valid UTF-8), `0x02` noise key, `0x03` Ed25519 key. Unknown TLVs skipped. |
| Signing | Ed25519 over the PKCS#7-padded v1 encoding with TTL 0, the signature omitted and the signature and RSR flags cleared. |
| iOS signature check | MeshCore → Bitchat payloads are at most 99 bytes: iOS up to 2.1.1 re-compressed 100+ byte payloads before verifying. iOS 2.1.2 (#2087) verifies over the received bytes, so raising the limit is safe for current apps; it stays at 99 for phones on older iOS. Announces are at most 83 bytes. |
| Padding | Decoding accepts trailing wire padding; the signing representation is padded. |
| TTL | Outgoing packets use TTL 7. |
| Timestamps | iOS drops any live packet more than 2 minutes off its clock; Android drops a live announce more than 10 minutes off and (main, #888, unreleased) any packet more than 10 minutes in the future and a public message more than 2 minutes ahead or 6 hours old. Clock source: Bitchat time, else the RTC if not before the firmware build date, else the build date. Taken only from announces heard directly (TTL 7), after the duplicate check; an untrusted clock takes the first one, otherwise it must be signed by the key it carries with the matching peer ID. ±60 s ignored, later time from one verified peer, earlier only when two verified peers agree within 10 minutes. **ZephCore:** the MeshCore RTC is set only when it was before the build date or set by the bridge, and only forward (the fork also stepped it back). |
| Sender rate | MeshCore → Bitchat is queued and released under the app's buckets with a margin: burst 6 then 1 per 11 s, 18 chars/s, 1 link per 33 s. Each 99-byte part is one queue entry; the queue holds 12 parts (`CONFIG_ZEPHCORE_BITCHAT_TX_QUEUE_SLOTS`; the fork used 12 on nRF52, 32 on ESP32). A message that does not fit whole is dropped. Timestamps are taken at release. |
| Payload caps | Sent messages are uncompressed and unfragmented, ≤ 99 bytes. |
| REQUEST_SYNC | Requests for another peer are ignored. The apps sync in rounds per packet type (TLV `0x04`, a little-endian bitfield of 1 to 8 bytes: bit 0 ANNOUNCE, 1 MESSAGE, 2 LEAVE, 5 FRAGMENT, 7 FILE_TRANSFER, 10 GROUP_MESSAGE); cached messages are replayed only for a round that includes MESSAGE, or a request without the TLV. Cached packets go back with TTL 0 and the request-sync-response flag `0x10` (byte 11, outside the signature; iOS drops a non-RSR packet older than 2 minutes, Android ignores the flag) to every subscribed phone. iOS also drops an RSR packet from a link it did not ask, so a phone that did not request the sync ignores the replay. Every request is answered with a TTL 0 announce. **ZephCore:** the received wire bytes are replayed, not a re-encoding of the decoded packet (a compressed or v2 packet now reaches the requester as its sender signed it). Packets over 256 bytes are not cached. |
| Ignored types | `FILE_TRANSFER`, `VOICE_FRAME` (0x29), 0x2A/0x2B, `ANNOUNCE_V2` (0x2C), `VIDEO_FRAME` (0x2D) and unknown types are never bridged. The newer `0x04` courier envelope, `0x23` board post, `0x24` prekey bundle, `0x25` private group message, `0x26`/`0x27` ping/pong and `0x28` Nostr carrier are ignored (0x23 to 0x28 fail validation as unknown). |
| Announce TLVs (apps) | Android now emits capabilities `0x05` and bridge geohash `0x06`; the bridge skips unknown TLVs and sends neither. |

Found in the check of 2026-12-21 and fixed in both bridges: sync replies lacked the RSR flag, so iPhones dropped
every replayed message older than 2 minutes, and the bridge replayed its messages for every sync round. The new
future-timestamp bounds need nothing beyond what iOS already required; packet format, type values, signing and
announce TLVs are unchanged.

The check of 2026-12-24 found no protocol change. Fixed in both bridges by reading the apps' decoders: a node name
cut inside a character made iOS reject the announce and with it every message of the bridge; bytes that are not
valid UTF-8 are now removed from outgoing messages; a clock corrected backwards no longer mutes phone messages.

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

Static RAM and flash from the release build reports (`west build`, companion role with `bitchat.conf`: SMP,
settings/NVS and the WiFi companion are left out to save RAM and flash), v0.11 on ZephCore 1.19.1:

| Board | Flash | RAM / DRAM |
|---|---|---|
| rak4631 (nRF52840) | 403,168 B (57.9% of 680 KB) | 249,484 B (95.2% of 256 KB) |
| wio_tracker_l1 (nRF52840, display UI) | 466,332 B (67.4% of 676 KB) | 259,468 B (99.0% of 256 KB, 2.6 KB free) |
| heltec_wifi_lora32_v3 (ESP32-S3, no PSRAM) | 586,572 B app (14.8% of its slot) | DRAM 315,864 B (83.0%) |
| heltec_wireless_tracker_v2 (ESP32-S3, no PSRAM, native USB) | 654,252 B app (16.5% of its slot) | DRAM 380,288 B (99.9%, 384 B free) |
| heltec_wifi_lora32_v4 (ESP32-S3, PSRAM) | 653,676 B app (8.0% of its slot) | DRAM 259,256 B (68.1%) |

Every nRF52840 and nRF54L15 release board is between 94 and 99 % RAM; that is the static budget, sized at link
time. On ESP32-S3 boards with PSRAM the companion's contact table and offline queue (`CompanionMesh`, ~110 KB)
live in PSRAM, as in ZephCore's WiFi companion builds; boards without PSRAM keep it in DRAM. The per-board table
of each release is in its release notes.

On nRF52840 the bridge's own static RAM is about 29 KB: bridge state 10.5 KB (history 2.2 KB, two fragment buffers
2.3 KB, relay and part queues 2.5 KB, TX queue 1.2 KB, peer and duplicate caches 2 KB), inflater 8.4 KB, shared RX/TX
message + reassembly + scratch buffers 3.8 KB, BLE RX ring (4 slots) and TX queue (10 slots) 4.6 KB. `bitchat.conf`
drops SMP/bonding/settings (`CONFIG_BT_SMP=n`, `CONFIG_SETTINGS=n`) and trims extra ACL RX buffers
(`CONFIG_BT_BUF_ACL_RX_COUNT_EXTRA=1`) so `wio_tracker_l1` stays within its 256 KB RAM budget. Lowering
`CONFIG_ZEPHCORE_BITCHAT_MAX_PAYLOAD` or `CONFIG_BT_MAX_CONN` buys additional headroom if needed.

## Verification

- **Host tests** (`python3 tests/run.py run` and `python3 tests/run.py run --sanitize`): 350/350 cases passing
  (including the Bitchat cases `UNIT-BITCHAT-*`). They cover the fork's split and clock-policy tests, v1/v2 decode (including v2 4-byte
  compressed sizes) and encode against hand-written bytes, the signing preimage, a signed announce checked the way the
  apps check it (peer ID from the noise key, signature by the announced key), raw and zlib inflate with fixed and
  dynamic Huffman blocks, the packet ID, full-payload dedup, `bitchat_region` `prefs.json` round-trip, encrypted TLV
  rejection, and the bridge against a scripted mesh and link: relay delay and timestamp (including cold-boot RTC),
  filters and echo suppression, long messages in parts, pacing and monotonic TX timestamps, `REQUEST_SYNC` with
  Android/iOS-compatible 2-byte-length GCS filters and `sinceTimestamp`, the RSR flag on replays (v1 and v2 headers)
  and per-type sync rounds, clock adoption, fragments, `LEAVE` peer
  eviction, announces and PING.
- **Hardware smoke test (Heltec Wireless Stick Lite V3 / ESP32-S3, `heltec_wifi_lora32_v3` + `serial_companion.conf`
  + `bitchat.conf`)**: verified over CP2102 UART (`DEVICE_QUERY`, `APP_START`, `GET/SET_CUSTOM_VAR` for
  `bitchat_region` including comma validation, `GET_CHANNEL`) and over BLE from macOS CoreBluetooth (service UUID
  discovery, ATT MTU 517 / 512 B write, CCCD subscription and delayed signed `ANNOUNCE`, real-time clock adoption from
  nearby Bitchat peer, `REQUEST_SYNC`, and `PING` → `PONG`).
- **Not yet hardware-verified**: nRF52840 boards (`rak4631`, `wio_tracker_l1`) on physical hardware, multi-phone
  load, iOS Bitchat app end-to-end, and ESP32 light sleep (`powersaving on`).
