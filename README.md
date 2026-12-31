# <img src="assets/Portnix-logo.svg" alt="Portnix" width="96" align="left"> Portnix

**Know Your Devices. Protect Your Data.**

Portnix is a personal Windows USB security monitor built with Python and PyQt6. It records USB connections, scans removable drives, watches file activity, identifies likely copies on selected PC folders, and keeps a searchable local history.

<br>

## Features

- Detect USB storage connections and removals with timestamps.
- Identify devices by vendor, product, serial, volume serial, and drive letter.
- Maintain trusted and unknown device status.
- Scan removable drives and compare file snapshots between connections.
- Watch live USB activity for created, modified, deleted, and renamed files.
- Watch Desktop, Downloads, Documents, or custom PC folders for matching copies.
- Detect matching files by name and size, with SHA-256 confirmation when practical.
- View dashboards, device details, file activity, drive trees, and plug history.
- Export drive trees and append events to monthly CSV logs.
- Store all history in a local SQLite database with optional database backups.
- Run in the system tray with optional password protection and Windows startup support.
- Choose dark, midnight, or light themes and multiple accent colours.

## Requirements

- Windows 10 or Windows 11
- Python 3.10 or newer
- PyQt6

## Installation

```powershell
git clone https://github.com/GH0STH4CKER/Portnix.git
cd Portnix
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python Portnix.py
```

## Privacy and Storage

Portnix is designed to run locally:

- No accounts, cloud services, or network APIs are required.
- USB files are read only; Portnix does not write to removable drives or execute their files.
- Event history is stored in `%APPDATA%\Portnix\portnix.db`.
- Monthly CSV logs are written under `%APPDATA%\Portnix\logs\` by default.
- The log folder and watched PC folders can be changed from Settings.
- Master-password authentication stores a salted PBKDF2-SHA256 hash, never the password itself.

## How Copy Detection Works

When a USB drive is indexed, Portnix builds an in-memory list of files by name and size. It also watches selected PC folders for changes. A PC file is reported as a likely USB copy only when:

1. The file name and size match a file found on a connected USB drive.
2. Its content can be SHA-256 verified and matches, or it is too large for hashing and remains a name-and-size match.

## Application Pages

| Page | Purpose |
|---|---|
| Dashboard | Monitoring status, connected devices, and recent activity |
| USB Devices | Device inventory, connection history, and trusted status |
| File Activity | USB file events and likely copy detections |
| Drive Tree | Indexed file and folder tree for an attached device |
| Plug History | Connection and removal log |
| Settings | Appearance, notifications, password, logs, startup, and watched folders |
| About | Version and application information |

## Version

Current source version: **1.2.0**

## License

No license has been declared for this repository yet.
