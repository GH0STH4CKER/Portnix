<p align="center">
  <img src="https://github.com/user-attachments/assets/b6c207d6-9764-4862-91cb-a22564c4a715" alt="Portnix Logo" width="180" />
</p>

<h1 align="center">🛡️ Portnix</h1>

<p align="center">
  <strong>Know Your Devices. Protect Your Data.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Windows-0078D6?style=for-the-badge&logo=windows&logoColor=white" alt="Platform Windows" />
  <img src="https://img.shields.io/badge/Python-3.13-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python" />
  <img src="https://img.shields.io/badge/UI-PyQt6-41CD52?style=for-the-badge&logo=qt&logoColor=white" alt="PyQt6" />
  <img src="https://img.shields.io/badge/Version-1.0.0-3b9eff?style=for-the-badge" alt="Version 1.0.0" />
  <img src="https://img.shields.io/badge/Storage-Local%20SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white" alt="SQLite" />
</p>

---

**Portnix** is a lightweight, single-file personal Windows security monitor built with **PyQt6**. It keeps track of every USB storage device connected to your PC, records file activity in real time, and alerts you when files appear to be copied from a USB drive to your computer—all **100% offline** with no accounts and no cloud.

> 🔒 **Read-Only & Safe:** Runs with normal user rights. Portnix only **reads** from USB drives—it never writes to them and never executes anything from them.

---

## ✨ Features

- **🔌 USB Plug-in & Removal Detection:** Instantly detects USB storage arrivals and removals using Windows `WM_DEVICECHANGE` broadcasts, capturing timestamps, vendor, product, serial number, volume label, filesystem, and capacity.
- **🌳 Drive Tree Snapshots:** Records a complete folder/file tree of every connected USB drive (up to 300,000 entries) and highlights what was **added**, **removed**, or **changed** since the last time it was seen.
- **👁️ Live File Activity Monitoring:** Watches connected USB drives in real time via `ReadDirectoryChangesW` (no polling) to log files written, modified, deleted, or renamed.
- **🕵️ Copy-to-PC Detection:** Watches chosen PC folders (defaults to `Desktop`, `Downloads`, and `Documents`) and flags new files that match a file on a connected USB drive by name, size, and **SHA-256 hash**.
- **✅ Device Trust Management:** Give USB devices friendly names and mark recognized drives as **Trusted** so unknown devices stand out immediately.
- **🔐 Master Password Protection:** Optional salted PBKDF2-HMAC-SHA256 master password required to exit from the system tray (and optionally to reopen the window), complete with brute-force lockout and failed-attempt logging.
- **📊 Permanent Local History & CSV Logs:** Stores everything in a local SQLite database and automatically appends events to monthly CSV log files (`portnix_activity_YYYY-MM.csv`) with spreadsheet formula-injection protection.
- **⚠️ Unclean Exit Detection:** Uses a heartbeat check to log if Portnix was terminated via Task Manager, crashed, or lost power between sessions.
- **🎨 Customizable UI:** Includes **Dark**, **Midnight (pure black)**, **Light**, and **Follow Windows** themes, 5 accent colors, adjustable text sizes, system tray integration, and silent mode.

---
## 🎥 Live Demo

See Portnix's UI, live USB detection, and real-time file event logging in action:

https://github.com/user-attachments/assets/f5a0923a-be4b-4fb4-93dc-8384358fd44f



## 📥 Download & Run

### Option 1: Standalone Executable (Recommended)
1. Go to the [Releases](https://github.com/GH0STH4CKER/Portnix/releases) page.
2. Download **`Portnix.exe`**.
3. Run it—no installation or Python required.

### Option 2: Run from Source
Make sure you have **Python 3** and **PyQt6** installed on Windows:

```bash
git clone [https://github.com/GH0STH4CKER/Portnix.git](https://github.com/GH0STH4CKER/Portnix.git)
cd Portnix
pip install PyQt6
python Portnix.py
