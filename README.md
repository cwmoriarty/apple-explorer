# apple-explorer

Open, browse, mount, and copy files from Mac drives and backups on **Windows 10/11 (`x64` & `ARM64`)**, **Linux**, and **macOS** — standalone C11 binary with no Java or installer required. Browsing and extraction work directly from disk images and raw drives; optional live mounting runs in user space via FUSE3 (Linux), FUSE-T (macOS), or WinFsp / built-in ProjFS (Windows).

## Quick Start

### Windows 10 & 11 (Zero-Install Portable GUI)
1. Download `apple-explorer-v0.4.1-windows-x64-portable.zip` (Intel/AMD) or `apple-explorer-v0.4.1-windows-arm64-portable.zip` (ARM64) from [Releases](https://github.com/cwmoriarty/apple-explorer/releases/latest).
2. Unzip anywhere and double-click **`AppleExplorer.exe`**.
3. Open a `.dmg`, `.sparsebundle`, or plugged-in Mac drive, browse folders, extract files, or click **Mount Drive...**.

### Linux (`.deb` or Homebrew)
Install the Debian/Ubuntu package from [Releases](https://github.com/cwmoriarty/apple-explorer/releases/latest) or via Homebrew:
```bash
sudo apt install ./apple-explorer_0.4.1_amd64.deb
# or: brew install cwmoriarty/tap/apple-explorer
```

> [!NOTE]
> If Homebrew says `Refusing to load formula ... from untrusted tap`, trust the tap once, then install again:
> ```bash
> brew trust cwmoriarty/tap
> ```
Mount Mac drives directly with standard `mount`:
```bash
sudo mount -t apfs /dev/sdb2 /mnt/mac -o ro,uid=1000
sudo mount -t hfsplus-tm /dev/sdc2 /mnt/timemachine -o ro,uid=1000
sudo mount -t sparsebundle /srv/nas/MacBackup.sparsebundle /mnt/backup -o ro,uid=1000
```

### macOS (Homebrew)
```bash
brew install cwmoriarty/tap/apple-explorer
```

## What It Opens

- **APFS & FileVault 2:** Reads encrypted and unencrypted APFS volumes, `decmpfs` compressed files, and dated Time Machine snapshots (`/Snapshots` and `/Backups`).
- **HFS+ & HFSX:** Reads Mac drives, resource forks, and legacy Time Machine `Backups.backupdb` folders (resolves directory hard links automatically). Includes opt-in read-write (`--rw`) for clean raw HFS+ shuttle drives.
- **Classic HFS:** Reads legacy Mac OS drives and disk images.
- **Disk Images & Backups:** Opens `.dmg`, `.sparseimage`, `.sparsebundle`, and `.backupbundle` directly — no extraction or `fsck` needed.

## Common CLI Commands

```bash
# Inspect a drive, .dmg, or .sparsebundle
apple-explorer probe Backup.sparsebundle

# List partitions, APFS volumes, or Time Machine snapshots
apple-explorer partitions DiskImage.dmg
apple-explorer volumes ExternalSSD.img
apple-explorer snapshots TimeMachineAPFS.img

# Browse or copy files without mounting
apple-explorer ls Backup.sparsebundle /Backups.backupdb
apple-explorer extract TimeMachineAPFS.img /Backups/2026-11-24-103000/Users ./RestoredUsers

# Mount on Windows (WinFsp drive letter or built-in Windows ProjFS folder)
apple-explorer mount ExternalMacDrive.img E: --backend winfsp
apple-explorer mount CleanHFSPlus.img E: --backend winfsp --rw
apple-explorer mount Backup.sparsebundle C:\Mounts\MacBackup --backend projfs

# Mount on macOS or Linux via FUSE3 / FUSE-T
apple-explorer-mount Backup.sparsebundle /Volumes/MacBackup
apple-explorer-mount -o rw CleanHFSPlus.img /Volumes/MacHFSPlus
```

## Build from Source

Zero external library dependencies required:
```bash
make
make check
sudo make install
```

## Used By

- **[Montserrat](https://github.com/cwmoriarty/montserrat):** Mounts `.sparsebundle` / `.backupbundle`, Time Machine backups, APFS snapshots, and opt-in HFS+ read-write drives on macOS.
- **[TestDisk-NG](https://github.com/cwmoriarty/TestDisk-NG):** Recovers files from damaged HFS, HFS+, `Backups.backupdb`, and APFS partitions.

## License

MIT License.
