# PS5 App Dumper

**PS5 App Dumper**

A small utility to dump PS5 application files from the console's `pfsmnt` to a connected USB storage device. This project builds into an ELF payload that runs on the PS5 and copies the app files to a mounted USB drive — **it does not support network transfers**.

Since v1.11 the payload also serves a **web interface**. Start it once, then drive the dump from your phone or PC: pick the running title, pick the drive, change the settings and watch the progress live. On 14.xx, GPU decryption closes the game after the copy.

---

## Important note

This tool **only dumps to USB**. The web interface controls the dump over the network, but the files themselves are always written to a drive attached to the console. It does **not** stream or transfer dumps over the network.

---

## Web interface

![Web UI](docs/webui.png)

1. Plug in the USB drive and start the payload (see *Usage* below). A notification shows the address, for example `http://192.168.1.42:8081`.
2. Open that address in any browser on the same network — a phone or PC works well, or the console's own browser.
3. Pick the title under **Installed** and press **Start**, or launch the game on the console yourself.
4. Once it shows up under **Running**, choose the destination drive and press **Start dump**.

The page shows every mounted title with its name, icon and version, the size of the selected title against the free space on each drive, the live transfer rate with an ETA, and the full log output. Settings changed in the page are written straight to `config.ini`.

**Starting titles:** the **Installed** tab lists what is installed on the console, internal and external drives alike. Press **Start** and the payload launches the title, waits for it to mount and selects it for you. A PS5 runs one game at a time, so starting a title closes the running one — the button asks first.

Not every title starts this way. A title that the console itself refuses to launch from the home screen will not start from here either, and the page says so. If the console does not expose the launch service at all, the tab still lists the titles but without Start buttons.

**Mounting without launch:** the **Mount** tab reads PS5 games from
`/system_data/priv/mms/app.db` and their DLC from `addcont.db`. Press **Mount**
to attach the selected installed `app.pkg` or `ac.pkg` directly from its
existing BFS location; no temporary package and no full-file copy is created.
The result appears under **Running** and can be dumped normally. Only one item
mounted by this payload is active at a time. Use **Unmount** before selecting
another item. Mount state is kept in `/data/ps5-app-dumper-ppr.state`, so the
same payload can recover and unmount it after a restart.

For a batch dump, tick the available games or DLC entries and press
**Dump selected**. The payload mounts, dumps and unmounts each item in order;
an item error is logged and the remaining queue continues. DLC output folders
use their content IDs so multiple add-ons for one title do not overwrite or
merge into the same `PPSA...-addcont0` directory.

This mode uses the stock two-stage `sceFsMountPprPkg` path and currently
accepts native PS5 FIH/PPR packages. PS4 packages continue to use the normal
launch flow. Plain PPR images carrying the `PPRPLAIN-NOAUTH!` superblock
marker are rejected before mounting.

**Port:** the first port tried is `8081`, because the homebrew launcher normally holds `8080`. If it is busy the payload walks up to nine ports further and announces the one it settled on. Set `web_port` in `config.ini` to pick another.

**Turning it off:** set `enable_webui = 0` to go back to the old behaviour (dump the running title immediately and exit), or `auto_start = 1` to keep the setting but dump right away.

> The interface has no password. Anyone on your network who can reach the console can start a dump while the payload runs — use it on a network you trust, and shut the payload down from the footer link when you are done.

---

## Requirements

* PS5 Payload SDK by John Tornblom (required). Download and install the SDK and make it available at build time (example: `/opt/ps5-payload-sdk`).

  * Repository: [https://github.com/ps5-payload-dev/pacbrew-repo](https://github.com/ps5-payload-dev/pacbrew-repo)

* A PS5 able to run payloads. The ordinary decryption path supports 1.00-13.60. Firmware 14.00, 14.10, 14.20, 14.22, 14.23, 14.40 and 14.42 use the GPU helper from [zefie/ps5-app-dumper](https://github.com/zefie/ps5-app-dumper). It was tested on 14.00 and 14.10; 14.40 was reported working. The remaining versions are experimental. A kernel panic was reported during 14.42 decryption.

* A USB drive formatted and mounted on the PS5 (the dumper writes files to the USB).

* **elfldr.elf** — all delivery methods require `elfldr.elf` running on the PS5 to accept and execute incoming payloads. For 14.xx use v0.28 or newer. Download: [https://github.com/ps5-payload-dev/elfldr/releases](https://github.com/ps5-payload-dev/elfldr/releases)

On 14.xx, a mounted PS5 game can be dumped as its mounted file tree without launching it. Encrypted SELF files are omitted, and any encrypted SELF files left in that output folder by an earlier attempt are removed. On every supported firmware, a running PS5 game can be dumped in full or with **Only binaries** selected; the latter writes executable files to a separate `<title-id>-binaries` folder. Firmware through 13.60 uses the ordinary SELF decrypter; 14.xx uses the GPU helper. On 14.xx, keep the game open until GPU preparation finishes. The dumper then asks the console to close it; if that fails, close it on the console and stay on the home screen. A failed GPU run requires a console restart before trying again. Decrypted executables are checked after placement, and unfinished dumps are reported as failures. DLC can be dumped without a running game; the copy is checked for any encrypted executables. ZIP64 backup is unavailable for mounted 14.xx game files and binaries-only dumps.

The Running, Installed and Mount tabs show the percentage of each game's `app.pkg` blocks present on the console, using `app.pbm` (one bit per 64 KiB block). The percentage is a measurement of package coverage, not an installation status: PlayGo may intentionally leave optional chunks out. It does not prevent launching or dumping. No percentage is shown when the bitmap is unavailable.

---

## Building

1. Download and install the required PS5 Payload SDK. Note its path (we'll use `/opt/ps5-payload-sdk` as an example).

2. Point the project at the SDK by exporting the environment variable or editing the `Makefile`:

```bash
export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
```

3. Build from the repository root:

```bash
make
```

You should get an ELF binary such as `ps5-app-dumper.elf`.

---

## Usage

Every method needs the USB drive **plugged into the console**. With the web interface the game can be started after the payload; in headless mode (`enable_webui = 0`) the game has to be **running already** when the payload launches.

### Method 1 — Homebrew launcher + webserv

1. **Copy `ps5-app-dumper` folder** to:

   * `/data/homebrew/`
   * `/mnt/usb#/homebrew/` *(replace `#` with your USB number, e.g., `usb0`, `usb1`, etc.)*
   * `/mnt/ext#/homebrew/` *(replace `#` with your EXT number, e.g., `ext0`, `ext1`, etc.)*

2. **Included Payload Files:**

   * `ps5-app-dumper.elf`
   * `homebrew.js`

3. Open the Homebrew Launcher with webserv loaded. You will see **PS5 App Dumper** listed. Select it — the payload starts in the background and shows the address of its web interface as a notification.

**Downloads:**

* Homebrew launcher: [https://github.com/ps5-payload-dev/websrv/releases/tag/v0.24](https://github.com/ps5-payload-dev/websrv/releases/tag/v0.24)
* webserv: [https://github.com/ps5-payload-dev/websrv/releases/tag/v0.26.1](https://github.com/ps5-payload-dev/websrv/releases/tag/v0.26.1)

### Method 2 — Send payload with Netcat GUI (Modded Warfare)

1. On your PC, run the Netcat GUI (Modded Warfare) to prepare to send the payload.

2. Ensure the USB drive is plugged into the console.

3. Use the Netcat GUI to send the `ps5-app-dumper.elf` payload to the PS5. The payload starts its web interface and reports the address as a notification; open it in a browser to run the dump.

**Downloads:**

* Netcat Gui 1.3: [https://www.sendspace.com/file/v765gd](https://www.sendspace.com/file/v765gd)

### Method 3 — Send payload with socat

1. Put `ps5-app-dumper.elf` in the folder where you'll run `socat` from.

2. With the USB drive plugged in, run the following command on your PC with cmd (replace `<ip>` with the PS5 IP address):

```bash
socat -t 99999999 - TCP:<ip>:9021 < ps5-app-dumper.elf
```

3. The payload will be sent to the PS5 and its log output appears in the socat status window. Open the announced address in a browser to run the dump.

**Download (socat for Windows)**: [https://github.com/tech128/socat-1.7.3.0-windows](https://github.com/tech128/socat-1.7.3.0-windows)

---

## Configuration

`config.ini` lives next to the dump, in `<drive>/homebrew/`. It is created on first run and rewritten whenever a setting is changed in the web interface.

| Key | Default | Meaning |
| --- | --- | --- |
| `enable_webui` | `1` | Serve the web interface instead of dumping right away |
| `auto_start` | `0` | Dump the running title immediately, even with the web UI enabled |
| `web_port` | `8081` | First TCP port tried for the web interface |
| `dump_subdir` | `homebrew` | Folder below the drive that receives the dump |
| `enable_decrypter` | `1` | Decrypt SELF/SPRX files while dumping |
| `enable_elf2fself` | `0` | Re-sign decrypted executables as FSELF |
| `enable_backport` | `0` | Patch SDK versions down — advanced, may break the dump |
| `ps4_backport_level` | `4` | PS4 SDK target, 1-6 |
| `ps5_backport_level` | `1` | PS5 SDK target, 1-10 |
| `enable_logging` | `1` | Write `log.txt` next to the dump |
| `enable_compression` | `0` | Stream the backup directly into a universal ZIP64 `.zip` archive |
| `split` | `3` | PS4 layout: 0 game and update merged, 1 game only, 2 update only, 3 separate game and update folders |

Compressed backups use ZIP64 with Deflate level 1 for broad Windows, Linux and
macOS compatibility. Bulk game data is written directly to `*.zip.partial` as
it is read from the console. Only metadata and executable files that may still
be decrypted, converted or backported use a small staging tree; there is no
second pass over a complete dump folder. A merged PS4 dump with a mounted patch
stages both parts so each patched file appears only once in the ZIP. The central
directory is closed and the file is renamed to `*.zip` only after a successful
dump. A failed or stopped
job removes the incomplete archive and staging tree. Use exFAT, NTFS or UFS for
large archives; FAT32 is rejected because a single file cannot exceed 4 GB.

When a PS5 dump has a source PKG, `<dump-folder>.pkg-metadata/` is saved next to
the dump folder or as a separate directory inside the ZIP64 archive. It contains
`package.json` with the FIH, CNT and SI ranges and CNT records, plus the original
`param.json` when the CNT entry is available in plaintext. If the mount exposes
`naps_pkg_layout.dat`, the dumper reads the byte count declared in FIH and saves
the layout after its SHA3-256 matches. `package.json` records the export status.
For a compressed layout inode, it verifies the live PFS node against `fstat`
and the FIH size, temporarily clears its compression bit, reads at most 64 MiB
of stored bytes into memory, and restores the bit before hashing or writing
the output. This path has no firmware-specific address table: incompatible
inode layouts fail validation without a kernel write. A failed restoration
stops the dump and is reported as a critical error.

### GP5 project

The PS5 finalization step writes `<dump-folder>.pkg-metadata/<dump-folder>.gp5`
for applications and add-on content. Keep the two sibling directories together
when moving them or extracting a ZIP64 backup. Paths in the project are relative
to the GP5. The file list includes streamed ZIP entries.

For applications, the exporter reads `sce_sys/playgo-chunk.dat`,
`playgo-hash-table.dat` and `playgo-ficm.dat`. It matches destination paths
against the sorted hash table and writes explicit `chunk` attributes and a
`chunk_info` section. This preserves chunk labels, languages, operation modes,
scenario order, initial chunk counts and the default scenario. The GP5 uses
`playmode` and layer 0. Unmatched files default to chunk 0. The log reports
the number of unmatched data files.

After successful conversion the three binary tables remain on disk but are
omitted from the project. Localized `playgo-scenario.json` remains a project
input when present. Missing or inconsistent tables leave the original inputs
in the project without explicit assignments. PlayGo recovery is independent
of PFS and NAPS availability. Add-on projects omit `chunk_info`.

For layout recovery, the exporter looks for `naps_pkg_layout.dat` and an already
expanded, plain logical `pfs_image.dat` in the metadata directory, then in the
output folder. The generator does not expand the image. It reads the PPR inode
and directory metadata at the end of the image, checks the original file
offsets and lengths against NAPS, and orders matching files by AFID. Unmatched
paths follow in lexical order. The two layout inputs are excluded from GP5.
In ZIP mode, these inputs, if present as output files, need staging space
until the archive is finalized.

For files whose size still matches, the exporter marks observed compression
and combines adjacent runs of the same shuffle pattern into `cmp_hints`.
Equal size does not prove unchanged contents. Raw blocks alone do not establish
that compression was disabled. A resized file keeps its order without old
hints. If either input is missing or incompatible, the log explains the
fallback to a path-sorted GP5 without hints. This project does not reproduce
physical block boundaries or deduplication decisions.

---

## Contributing

Contributions are welcome. When opening issues or PRs, please include:

* Steps to reproduce the issue.
* Build logs and console output.
* The PS5 firmware version used during testing and any relevant SDK info.

---

## Credits / Links

* Project reference (This Project is base off pfsmnt): [https://github.com/logic-68/pfsmnt-dumper](https://github.com/logic-68/pfsmnt-dumper)
* Project repository: [https://github.com/EchoStretch/ps5-app-dumper](https://github.com/EchoStretch/ps5-app-dumper)
* PS5 Payload SDK (John Tornblom / pacbrew-repo): [https://github.com/ps5-payload-dev/pacbrew-repo](https://github.com/ps5-payload-dev/pacbrew-repo)
* PS5-SELF-Pager ( By Idlesauce): [https://github.com/idlesauce/ps5-self-pager](https://github.com/idlesauce/ps5-self-pager)
* PS4-App-Dumper ( By Alazif @ Scene-Collective): [https://github.com/Scene-Collective/ps4-app-dumper](https://github.com/Scene-Collective/ps4-app-dumper)
---
