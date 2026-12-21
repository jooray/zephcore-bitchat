# Maintaining ZephCore-BitChat

How this fork is kept up to date and released: merging upstream ZephCore, re-checking the Bitchat protocol,
building every release board, publishing, and the five-minute hardware check. The bridge itself is described in
[bitchat-bridge.md](bitchat-bridge.md). Upstream's contribution rules in `AGENTS.md` apply too.

## The repository

- `origin` = `jooray/zephcore-bitchat` (our fork), `upstream` = `liquidraver/ZephCore`.
- The bridge branch is **`feature/bitchat-bridge`**; it is also the release branch. `master` is upstream's.
- The west workspace is the repository folder itself (`west init -l zephcore`): `zephyr/`, `modules/` and
  `bootloader/` sit next to `zephcore/` and are gitignored. A git worktree needs its own workspace: `west init -l`
  refuses inside an existing one, so copy `.west/config` from the main checkout into the worktree and run
  `west update --path-cache <main checkout>` (reuses its clones), then `west blobs fetch hal_espressif`.
- The sibling project [MeshCore-BitChat](https://github.com/jooray/MeshCore-BitChat) implements the same bridge
  on Arduino MeshCore. A protocol fix in one goes into the other in the same run, and both use the same release
  number (`vX.Y-bitchat` there, `vX.Y-zephcore-bitchat` here).

## Merging a new ZephCore release

Merge **release tags** (`<version>-zephcore`), not `master` or `dev`.

```bash
git fetch upstream --tags
git tag -l '*-zephcore' --sort=-v:refname | head -3                      # newest release tag
git tag backup/feature/bitchat-bridge-pre-<version> feature/bitchat-bridge  # local only
git worktree add _wt-merge -b factory/merge-upstream feature/bitchat-bridge
cd _wt-merge
git merge-tree --write-tree --name-only HEAD <version>-zephcore           # preview conflicts
git merge --no-ff <version>-zephcore
```

Where conflicts land: `.github/workflows/build.yml` (the compile-only roles, where the `bitchat.conf` compile
lives), `tests/CMakeLists.txt` (test and source lists), `tests/support/identity_utils_boundary.cpp` (one
`mesh::Utils::sha256` stub serves upstream's `test_sha256_zeros` and our `use_reference_sha256`) and
`tests/unit/prefs_json_tests.cpp`. They are usually "keep both sides".

The files that merge without a conflict need the closer look. Read our delta on top of upstream
(`git diff <version>-zephcore -- zephcore/`) and check:

- New upstream code calling `zephcore_ble_*` / `ZephyrBLE` under a plain `CONFIG_BT` guard. In this fork the
  companion BLE transport is behind `CONFIG_ZEPHCORE_COMPANION_BLE`, which is off in Bitchat builds; a miss shows
  up as a link error in a Bitchat build.
- `CompanionMesh::onChannelMessageRecv`, `onChannelDataRecv`, `searchChannelsByHash`, `sendGroupMessage` and the
  flood-scope fields (`_send_scope`, `_send_scope_force_unscoped`) that `sendBitchatGroupMessage` uses.
- `NodePrefs` / `PrefsJson.cpp`: our key is `bc_region` (`bitchat_region`). The binary prefs layout is frozen
  upstream; new fields go to `prefs.json` only.
- The fragments `zephcore/CMakeLists.txt` adds by itself (`pm_esp32.conf`, `ble_ota.conf`,
  `wifi_companion.conf`): Bitchat builds skip all three for DRAM.
- Main-loop event bits: `MESH_EVENT_BITCHAT` is `MESH_EVENT_ROLE_BASE + 6`.

A Zephyr pin change in `zephcore/west.yml` needs `west update` and `west blobs fetch hal_espressif`. Compare the
Zephyr SDK version in `.github/workflows/build.yml` (`zephyr_sdk`) with the installed one.

## Re-checking the Bitchat protocol

On **every** merge and every release: the apps change the wire protocol without notice and drop non-conforming
peers silently. The procedure, the files to diff in both apps and the rules that are easy to break are in
MeshCore-BitChat's `AGENTS.md`, "Tracking the Bitchat protocol". The baseline in
[bitchat-bridge.md](bitchat-bridge.md#bitchat-protocol-baseline) names the app commits of the last check; diff
from there. A difference is fixed in both bridges before the release, with a host test, and the baseline table
and date are updated.

## Tests

```bash
python3 tests/run.py run                 # every host case
python3 tests/run.py run --sanitize      # ASan + UBSan, what CI runs
```

On macOS the sanitizer run needs `ASAN_OPTIONS=detect_leaks=0:halt_on_error=1`: Apple's ASan has no leak
checker, and with `run.py`'s default `detect_leaks=1` every test binary aborts at start. The Bitchat cases are
`UNIT-BITCHAT-*` and `UNIT-BITCHAT-BRIDGE-*` in `tests/unit/bitchat_*_tests.cpp`.

## The release boards

A release ships every **companion** row of the board manifests that the release machine's toolchains can build,
with `boards/common/bitchat.conf` added. The list comes from the manifests:

```bash
python3 zephcore/scripts/board_manifest.py check
for g in nrf nrf54l; do python3 zephcore/scripts/board_manifest.py matrix $g | grep '|companion|'; done
python3 zephcore/scripts/board_manifest.py matrix esp32 companions | grep esp32s3
```

Today that is 35 targets and 67 files: 21 nRF52840 boards plus the `heltec_t114` `noscreen` variant (`.uf2` and
`.zip` each), 10 ESP32-S3 boards (`-merged.bin` and `-update.bin`) and 3 nRF54L15 boards (`.hex`). Left out, and
said so in the release notes: classic ESP32 (`ttgo_tbeam`), the RISC-V ESP32-C3/C6 boards and `xiao_mg24`
(their toolchain or HAL is not installed; the release machine's Zephyr SDK carries only `arm-zephyr-eabi` and
`xtensa-espressif_esp32s3_zephyr-elf`), and `lora_e5_mini` (STM32WL, no Bluetooth).

## Building the release images

Every image is built **pristine in a fresh build directory**, from a clean tree, and every setting comes from
files in the repository: the manifest row, its fragments and `bitchat.conf`. Never release from a build directory
that was configured by hand or reconfigured with extra `-D` options: a setting that lives only in a build folder
makes the release impossible to reproduce. Per manifest row `target|role|variant|confs|stem|sysbuild`:

```bash
west build -b <target> zephcore --pristine always -d <fresh dir> [--sysbuild | --no-sysbuild] \
  -- -DEXTRA_CONF_FILE="[<confs>;]boards/common/bitchat.conf"
```

Packaging follows `build.sh`'s `package()`, with the build directory in place of `build/`:

| Platform | Files | From |
|---|---|---|
| nRF52840 | `.uf2` (bootloader drive), `.zip` (DFU) | `zephyr/zephyr.uf2`, `zephyr/zephyr.zip` (`adafruit-nrfutil` must be on the path) |
| nRF54L15 | `.hex` (SWD) | `zephyr/zephyr.hex` |
| ESP32-S3 | `-merged.bin` (whole flash at `0x0`), `-update.bin` (signed app for OTA or `0x10000`, not bootable alone) | `esptool merge-bin` of `mcuboot/zephyr/zephyr.bin` at `0x0` and `zephcore/zephyr/zephyr.signed.bin` at `0x10000`; flash size from `zephcore/scripts/dts_flash_size.py` |

Asset names: `<stem>-bitchat[-<variant>]-vX.Y-zephcore-bitchat-<short sha>` plus the extension or suffix above.
`<short sha>` is the commit the images were built from, the last one that changes firmware; commits after it on
the release tag touch only docs and tests.

Record flash and RAM per board from the `Memory region` table in each build log (for ESP32-S3 the `zephcore`
image) and update the [Memory table](bitchat-bridge.md#memory). Anything above **95 %** is named in the release
notes. nRF52840 boards with a display are the tightest on RAM.

One failed board blocks the release: fix it, or leave it out with the reason in the release notes. Never drop a
board silently.

## Releasing

1. Merge, re-check the protocol, run both test commands, build every board, and have the merge resolution and
   any bridge change reviewed by someone (or an agent) who did not write them.
2. Fast-forward `feature/bitchat-bridge` to the work branch and push it to `origin`, fast-forward only.
3. Tag and publish (no CI builds these images):

   ```bash
   git tag -a vX.Y-zephcore-bitchat -m "ZephCore-BitChat vX.Y-zephcore-bitchat"
   git push origin vX.Y-zephcore-bitchat
   gh release create vX.Y-zephcore-bitchat -R jooray/zephcore-bitchat --verify-tag \
     --title "ZephCore-BitChat vX.Y-zephcore-bitchat" --notes-file <notes.md> <out dir>/*
   gh release view vX.Y-zephcore-bitchat -R jooray/zephcore-bitchat --json assets --jq '.assets|length'
   ```

   Always pass `-R jooray/zephcore-bitchat`: without it `gh` resolves to upstream's repository.
4. Release notes: the ZephCore version merged, what changed in the bridge, the protocol re-check result, boards
   above 95 %, boards left out and why, and a link to the MeshCore-BitChat release of the same number. The
   previous release body is the template. Releases are not labelled as untested on hardware.
5. Update the release link and status line in `README.md`, and the project page
   (cypherpunk.today/meshcore-bitchat) where it names a ZephCore-BitChat version.

## Hardware check (five minutes)

Not part of the release gate; a problem found here is a new bug. Agents do not flash boards unless asked.

1. **Heltec V3 / Wireless Stick Lite V3 (ESP32-S3):** `esptool --chip esp32s3 write-flash 0x0
   heltec_wifi_lora32_v3-esp32s3-procpu-bitchat-<version>-<sha>-merged.bin`. Connect the MeshCore app over USB
   and check it talks to the node.
2. **One nRF52840 board** (Wio Tracker L1 or RAK 4631): double-tap reset and copy the `.uf2` to the bootloader
   drive.
3. Open Bitchat (Android and, if you have one, iOS) near the board: the node appears as a peer within a minute.
4. Write in Bitchat's public chat: the message arrives on `#mesh` on a MeshCore node as `📱 nick: text`.
5. Send on `#mesh` from a MeshCore companion: it appears in Bitchat as `<sender> text`. A 200-character message
   arrives in `[i/n]` parts, none hidden.
6. Restart the Bitchat app, on an iPhone in particular: the history synced from the bridge appears once, including
   messages older than two minutes, without duplicates.
