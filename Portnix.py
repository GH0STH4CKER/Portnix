#!/usr/bin/env python3
"""
Portnix - Know Your Devices. Protect Your Data.

A personal Windows security monitor (single file, PyQt6 only):
  * Detects USB storage plug-in / removal events with timestamps and device details
  * Records a file/folder tree of every USB drive (and shows what changed since last time)
  * Watches the USB drive live and logs files written, changed, deleted or renamed on it
  * Watches chosen PC folders and flags files that look like copies of USB files
  * Keeps everything in a local SQLite database. Offline, no accounts, no cloud.

Runs with normal user rights. It only READS from USB drives - it never writes to them
and never executes anything from them.
"""
from __future__ import annotations

import csv
import ctypes
import datetime as dt
import hashlib
import hmac
import json
import logging
import os
import queue
import stat as statmod
import sqlite3
import struct
import sys
import threading
import time
from pathlib import Path
from typing import Callable, Optional

from PyQt6.QtCore import (
    QAbstractNativeEventFilter, QLockFile, QObject, QRunnable, QThread, QThreadPool,
    QTimer, QUrl, Qt, pyqtSignal,
)
from PyQt6.QtGui import QAction, QBrush, QColor, QDesktopServices, QFont, QGuiApplication, QIcon, QPainter, QPixmap
from PyQt6.QtWidgets import (
    QAbstractItemView, QApplication, QCheckBox, QComboBox, QDialog, QFileDialog, QFrame,
    QHBoxLayout, QHeaderView, QInputDialog, QLabel, QLineEdit, QListWidget,
    QMainWindow, QMenu, QMessageBox, QPushButton, QScrollArea, QStackedWidget, QSystemTrayIcon,
    QTableWidget, QTableWidgetItem, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget,
)

# ============================================================================
# Constants and small helpers
# ============================================================================
APP_NAME = "Portnix"
APP_VERSION = "1.2.0"
TAGLINE = "Know Your Devices. Protect Your Data."
IS_WIN = sys.platform == "win32"

MAX_SCAN_ENTRIES = 300_000      # safety cap for the drive tree
SETTLE_SECONDS = 1.5            # wait for a copy to finish before logging a file
HASH_LIMIT = 256 * 1024 * 1024  # largest file we SHA-256 when matching copies
UI_ROW_LIMIT = 5000
TREE_NODE_LIMIT = 30000
NOISE_PARTS = {"system volume information", "$recycle.bin", "thumbs.db", "desktop.ini"}

log = logging.getLogger("portnix")


def data_dir() -> Path:
    base = os.environ.get("APPDATA")
    root = Path(base) if base else Path.home() / ".config"
    path = root / APP_NAME
    path.mkdir(parents=True, exist_ok=True)
    return path


def now_str() -> str:
    return dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def fmt_size(n) -> str:
    if n is None or n < 0:
        return "-"
    size = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{int(size)} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return "-"


def fmt_mtime(ts) -> str:
    if not ts:
        return ""
    try:
        return dt.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
    except (OSError, OverflowError, ValueError):
        return ""


def norm(rel: str) -> str:
    return rel.replace("\\", "/").strip("/")


def full_path(root: str, rel: str) -> str:
    return os.path.join(root, *norm(rel).split("/")) if rel else root


def is_noise(rel: str) -> bool:
    for part in norm(rel).lower().split("/"):
        if part in NOISE_PARTS or part.startswith("~$"):
            return True
    return False


def sha256_file(path: str, limit: int = HASH_LIMIT) -> Optional[str]:
    try:
        if os.path.getsize(path) > limit:
            return None
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


KIND_LABELS = {
    "usb_created": "Written to USB",
    "usb_modified": "Modified on USB",
    "usb_deleted": "Deleted from USB",
    "usb_renamed": "Renamed on USB",
    "copied_from_usb": "Copied from USB to PC",
    "new_since_last": "New on USB since last seen",
    "removed_since_last": "Gone from USB since last seen",
    "modified_since_last": "Changed on USB since last seen",
    "initial_scan": "First scan of drive",
    "warning": "Warning",
    "monitor_started": "Portnix started",
    "monitor_stopped": "Portnix stopped",
    "unclean_exit": "Portnix did not exit normally",
    "auth_failed": "Wrong password attempt",
    "app_unlocked": "Portnix opened with password",
}
KIND_COLOR_KEY = {
    "usb_created": "warn", "copied_from_usb": "danger", "usb_deleted": "orange",
    "new_since_last": "warn", "removed_since_last": "orange", "modified_since_last": "warn",
    "warning": "danger", "auth_failed": "danger", "unclean_exit": "danger",
}
COL = {"ok": "#34d399", "muted": "#8a93a3", "warn": "#fbbf24", "danger": "#f87171", "orange": "#fb923c"}


def kind_color(kind):
    return COL.get(KIND_COLOR_KEY.get(kind, ""))


def csv_safe(value):
    """Stop spreadsheet programs from running a file name like '=cmd|...' as a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def log_directory(db) -> Path:
    d = Path(db.get_setting("log_dir") or (data_dir() / "logs"))
    try:
        d.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    return d


# ============================================================================
# Database (SQLite, parameterized queries, thread-safe)
# ============================================================================
SCHEMA_V1 = """
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE devices (
    device_key TEXT PRIMARY KEY, name TEXT NOT NULL, friendly_name TEXT,
    vendor TEXT, product TEXT, serial TEXT, volume_serial TEXT,
    last_drive TEXT, last_label TEXT, last_fs TEXT, total_bytes INTEGER,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, connect_count INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE plug_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL,
    event_type TEXT NOT NULL CHECK (event_type IN ('connected','disconnected')),
    device_key TEXT NOT NULL, device_name TEXT NOT NULL, drive TEXT, label TEXT,
    fs TEXT, total_bytes INTEGER, free_bytes INTEGER, note TEXT
);
CREATE INDEX idx_plug_ts ON plug_events(ts);
CREATE TABLE file_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, device_key TEXT,
    device_name TEXT, kind TEXT NOT NULL, path TEXT NOT NULL, size INTEGER, detail TEXT
);
CREATE INDEX idx_file_ts ON file_events(ts);
CREATE TABLE device_files (
    device_key TEXT NOT NULL, path TEXT NOT NULL, size INTEGER, mtime REAL, is_dir INTEGER NOT NULL,
    PRIMARY KEY (device_key, path)
);
CREATE TABLE scans (device_key TEXT PRIMARY KEY, last_scan TEXT NOT NULL,
    entry_count INTEGER NOT NULL, truncated INTEGER NOT NULL);
"""
SCHEMA_VERSION = 2

DEFAULT_SETTINGS = {
    "notify_connect": "1", "notify_disconnect": "1", "notify_new_device": "1",
    "notify_copy": "1", "minimize_to_tray": "1", "autostart": "0", "silent_mode": "0",
    "log_enabled": "1", "theme": "dark", "accent": "Blue", "font_size": "13",
    "lock_window": "1",
}


def default_watch_folders() -> list:
    home = Path.home()
    return [str(home / n) for n in ("Desktop", "Downloads", "Documents") if (home / n).is_dir()]


class Database:
    def __init__(self, path):
        self.path = str(path)
        self._lock = threading.RLock()
        self.sink = None  # optional callable that receives every new event row
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._migrate()
        with self._lock, self._conn:
            for k, v in DEFAULT_SETTINGS.items():
                self._conn.execute("INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)", (k, v))

    def _migrate(self):
        with self._lock:
            ver = self._conn.execute("PRAGMA user_version").fetchone()[0]
            if ver > SCHEMA_VERSION:
                raise RuntimeError("Database was created by a newer version of Portnix.")
            if ver < 1:
                self._conn.executescript(f"BEGIN;{SCHEMA_V1}PRAGMA user_version=1;COMMIT;")
            if ver < 2:
                self._conn.executescript(
                    "BEGIN;ALTER TABLE devices ADD COLUMN trusted INTEGER NOT NULL DEFAULT 0;"
                    "PRAGMA user_version=2;COMMIT;")

    def close(self):
        with self._lock:
            self._conn.close()

    # settings -------------------------------------------------------------
    def get_setting(self, key, default=None):
        with self._lock:
            row = self._conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return row["value"] if row else default

    def set_setting(self, key, value):
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO settings(key,value) VALUES(?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))

    def delete_setting(self, key):
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM settings WHERE key=?", (key,))

    def get_bool(self, key) -> bool:
        return self.get_setting(key, "0") == "1"

    def set_bool(self, key, value: bool):
        self.set_setting(key, "1" if value else "0")

    def get_watch_folders(self) -> list:
        raw = self.get_setting("watch_folders")
        if raw is None:
            return default_watch_folders()
        try:
            return [str(p) for p in json.loads(raw)]
        except (ValueError, TypeError):
            return default_watch_folders()

    def set_watch_folders(self, folders: list):
        self.set_setting("watch_folders", json.dumps(folders))

    # devices --------------------------------------------------------------
    def upsert_device(self, info: dict) -> bool:
        """Insert/update a device. Returns True when this device was never seen before."""
        ts = now_str()
        with self._lock, self._conn:
            exists = self._conn.execute(
                "SELECT 1 FROM devices WHERE device_key=?", (info["key"],)).fetchone()
            vals = (info["name"], info["vendor"], info["product"], info["serial"],
                    info["volume_serial"], info["letter"], info["label"], info["fs"],
                    info["total"])
            if exists:
                self._conn.execute(
                    "UPDATE devices SET name=?,vendor=?,product=?,serial=?,volume_serial=?,"
                    "last_drive=?,last_label=?,last_fs=?,total_bytes=?,last_seen=?,"
                    "connect_count=connect_count+1 WHERE device_key=?", vals + (ts, info["key"]))
            else:
                self._conn.execute(
                    "INSERT INTO devices(name,vendor,product,serial,volume_serial,last_drive,"
                    "last_label,last_fs,total_bytes,device_key,first_seen,last_seen) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", vals + (info["key"], ts, ts))
        return not exists

    def touch_device(self, key):
        with self._lock, self._conn:
            self._conn.execute("UPDATE devices SET last_seen=? WHERE device_key=?", (now_str(), key))

    def set_friendly_name(self, key, name):
        with self._lock, self._conn:
            self._conn.execute("UPDATE devices SET friendly_name=? WHERE device_key=?",
                               (name or None, key))

    def display_name(self, key) -> str:
        with self._lock:
            row = self._conn.execute(
                "SELECT name,friendly_name FROM devices WHERE device_key=?", (key,)).fetchone()
        return (row["friendly_name"] or row["name"]) if row else key

    def set_trusted(self, key, trusted: bool):
        with self._lock, self._conn:
            self._conn.execute("UPDATE devices SET trusted=? WHERE device_key=?",
                               (1 if trusted else 0, key))

    def backup(self, dest: str):
        """Write a consistent copy of the whole database to another file."""
        with self._lock:
            out = sqlite3.connect(dest)
            try:
                self._conn.backup(out)
            finally:
                out.close()

    def list_devices(self) -> list:
        with self._lock:
            return [dict(r) for r in self._conn.execute(
                "SELECT * FROM devices ORDER BY last_seen DESC")]

    # events ---------------------------------------------------------------
    def _emit(self, rows):
        if self.sink:
            try:
                self.sink(rows)
            except Exception:
                log.exception("activity log write failed")

    def add_plug_event(self, etype, info, note=""):
        ts, name = now_str(), self.display_name(info["key"])
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO plug_events(ts,event_type,device_key,device_name,drive,label,fs,"
                "total_bytes,free_bytes,note) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (ts, etype, info["key"], name, info["letter"],
                 info["label"], info["fs"], info["total"], info["free"], note))
        details = (f"{note} | Label: {info['label'] or ''} | Filesystem: {info['fs'] or ''} | "
                   f"Free: {'' if info['free'] is None else info['free']} bytes | "
                   f"Serial: {info['serial'] or ''}")
        self._emit([[ts, "USB", etype.capitalize(), name, f"{info['letter']}:",
                     "" if info["total"] is None else info["total"], details]])

    def add_file_event(self, ts, key, dname, kind, path, size, detail="") -> dict:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "INSERT INTO file_events(ts,device_key,device_name,kind,path,size,detail) "
                "VALUES(?,?,?,?,?,?,?)", (ts, key, dname, kind, path, size, detail))
            rid = cur.lastrowid
        self._emit([[ts, "File", KIND_LABELS.get(kind, kind), dname or "", path,
                     "" if size is None else size, detail or ""]])
        return {"id": rid, "ts": ts, "device_key": key, "device_name": dname, "kind": kind,
                "path": path, "size": size, "detail": detail}

    def add_file_events_bulk(self, rows: list):
        with self._lock, self._conn:
            self._conn.executemany(
                "INSERT INTO file_events(ts,device_key,device_name,kind,path,size,detail) "
                "VALUES(?,?,?,?,?,?,?)", rows)
        self._emit([[ts, "File", KIND_LABELS.get(k, k), dn or "", p, "" if s is None else s, d or ""]
                    for (ts, _key, dn, k, p, s, d) in rows])

    @staticmethod
    def _like(text):
        return f"%{text}%"

    def list_plug_events(self, search="", etype=None, limit=UI_ROW_LIMIT) -> list:
        sql, args = "SELECT * FROM plug_events WHERE 1=1", []
        if etype:
            sql += " AND event_type=?"
            args.append(etype)
        if search:
            sql += " AND (device_name LIKE ? OR drive LIKE ? OR label LIKE ? OR note LIKE ?)"
            args += [self._like(search)] * 4
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(-1 if limit is None else limit)
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, args)]

    def list_file_events(self, search="", kind=None, limit=UI_ROW_LIMIT) -> list:
        sql, args = "SELECT * FROM file_events WHERE 1=1", []
        if kind:
            sql += " AND kind=?"
            args.append(kind)
        if search:
            sql += " AND (path LIKE ? OR device_name LIKE ? OR detail LIKE ?)"
            args += [self._like(search)] * 3
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(-1 if limit is None else limit)
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, args)]

    def count_today(self, table) -> int:
        assert table in ("plug_events", "file_events")
        since = dt.date.today().strftime("%Y-%m-%d") + " 00:00:00"
        with self._lock:
            return self._conn.execute(
                f"SELECT COUNT(*) FROM {table} WHERE ts>=?", (since,)).fetchone()[0]

    # snapshots ------------------------------------------------------------
    def get_snapshot(self, key) -> dict:
        with self._lock:
            return {r["path"]: (r["size"], r["mtime"], bool(r["is_dir"])) for r in
                    self._conn.execute("SELECT * FROM device_files WHERE device_key=?", (key,))}

    def get_snapshot_entries(self, key) -> list:
        with self._lock:
            return [(r["path"], r["size"], r["mtime"], bool(r["is_dir"])) for r in
                    self._conn.execute(
                        "SELECT * FROM device_files WHERE device_key=? ORDER BY path", (key,))]

    def replace_snapshot(self, key, entries):
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM device_files WHERE device_key=?", (key,))
        for i in range(0, len(entries), 5000):
            chunk = [(key, p, s, m, int(d)) for p, s, m, d in entries[i:i + 5000]]
            with self._lock, self._conn:
                self._conn.executemany(
                    "INSERT OR REPLACE INTO device_files VALUES(?,?,?,?,?)", chunk)

    def snapshot_upsert(self, key, rel, size, mtime, is_dir):
        with self._lock, self._conn:
            self._conn.execute("INSERT OR REPLACE INTO device_files VALUES(?,?,?,?,?)",
                               (key, rel, size, mtime, int(is_dir)))

    def snapshot_delete(self, key, rel):
        with self._lock, self._conn:
            self._conn.execute(
                "DELETE FROM device_files WHERE device_key=? AND (path=? OR substr(path,1,?)=?)",
                (key, rel, len(rel) + 1, rel + "/"))

    def set_scan(self, key, count, truncated):
        with self._lock, self._conn:
            self._conn.execute("INSERT OR REPLACE INTO scans VALUES(?,?,?,?)",
                               (key, now_str(), count, int(truncated)))

    def get_scan(self, key):
        with self._lock:
            row = self._conn.execute("SELECT * FROM scans WHERE device_key=?", (key,)).fetchone()
        return dict(row) if row else None


PBKDF2_ITERATIONS = 400_000
MIN_PASSWORD_LEN = 6


def _derive(password: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)


def has_master_password(db) -> bool:
    return bool(db.get_setting("pw_hash"))


def set_master_password(db, password: str):
    """Store only a salted PBKDF2 hash; the password itself is never saved."""
    salt = os.urandom(16)
    db.set_setting("pw_iter", str(PBKDF2_ITERATIONS))
    db.set_setting("pw_salt", salt.hex())
    db.set_setting("pw_hash", _derive(password, salt, PBKDF2_ITERATIONS).hex())


def clear_master_password(db):
    db.delete_setting("pw_hash")
    db.delete_setting("pw_salt")
    db.delete_setting("pw_iter")


def check_master_password(db, password: str) -> bool:
    stored, salt, iters = db.get_setting("pw_hash"), db.get_setting("pw_salt"), db.get_setting("pw_iter")
    if not (stored and salt and iters):
        return False
    try:
        candidate = _derive(password, bytes.fromhex(salt), int(iters)).hex()
    except ValueError:
        return False
    return hmac.compare_digest(candidate, stored)


def session_ending() -> bool:
    """True while Windows is logging off / shutting down (never block that with a password)."""
    try:
        return bool(QGuiApplication.isSavingSession())
    except Exception:
        return False


class ActivityLogger:
    """Appends every plug and file event to a monthly CSV file, automatically and permanently.

    If the file is locked (for example it is open in Excel) the rows are kept in memory and
    written on the next event, so nothing is lost.
    """
    HEADER = ["Time", "Category", "Activity", "Device", "Drive / File", "Size (bytes)", "Details"]

    def __init__(self, db: Database):
        self.db = db
        self._lock = threading.Lock()
        self._backlog: list = []

    def write(self, rows: list):
        if not self.db.get_bool("log_enabled"):
            return
        safe = [[csv_safe(c) if isinstance(c, str) else c for c in r] for r in rows]
        with self._lock:
            self._backlog.extend(safe)
            try:
                path = log_directory(self.db) / f"portnix_activity_{dt.date.today():%Y-%m}.csv"
                new = not path.exists() or path.stat().st_size == 0
                with open(path, "a", newline="", encoding="utf-8-sig" if new else "utf-8") as fh:
                    w = csv.writer(fh)
                    if new:
                        w.writerow(self.HEADER)
                    w.writerows(self._backlog)
                self._backlog.clear()
            except OSError as exc:
                log.warning("activity log not writable yet (%s); keeping %d rows",
                            exc, len(self._backlog))
                del self._backlog[:-50000]


# ============================================================================
# Pure helpers: tree text, snapshot diff, Windows structure parsing
# ============================================================================
def build_tree_text(title: str, entries) -> str:
    """Render entries [(rel, size, mtime, is_dir)] like the Windows `tree /F` command."""
    tree: dict = {}
    for rel, _size, _mtime, is_dir in entries:
        parts = norm(rel).split("/")
        node = tree
        for p in parts[:-1]:
            nxt = node.get(p)
            if not isinstance(nxt, dict):
                nxt = node[p] = {}
            node = nxt
        if is_dir:
            node.setdefault(parts[-1], {})
        else:
            node[parts[-1]] = None
    lines = [title]

    def walk(node, prefix):
        items = sorted(node.items(), key=lambda kv: (kv[1] is None, kv[0].lower()))
        for i, (name, child) in enumerate(items):
            last = i == len(items) - 1
            lines.append(prefix + ("\u2514\u2500\u2500 " if last else "\u251c\u2500\u2500 ") + name)
            if child is not None:
                walk(child, prefix + ("    " if last else "\u2502   "))

    walk(tree, "")
    return "\n".join(lines)


def diff_snapshots(prev: dict, entries):
    """Compare a stored snapshot with a new scan. Files only. Returns (added, removed, changed)."""
    cur = {norm(r): (s, m) for r, s, m, d in entries if not d}
    old = {p: (v[0], v[1]) for p, v in prev.items() if not v[2]}
    added = sorted(p for p in cur if p not in old)
    removed = sorted(p for p in old if p not in cur)
    changed = []
    for p in cur:
        if p in old:
            (s1, m1), (s2, m2) = old[p], cur[p]
            if s1 != s2 or abs((m1 or 0) - (m2 or 0)) > 2:
                changed.append(p)
    return added, removed, sorted(changed)


def parse_notify_buffer(buf: bytes) -> list:
    """Decode a FILE_NOTIFY_INFORMATION chain into [(action, relative_name)]."""
    out, off = [], 0
    while off + 12 <= len(buf):
        nxt, action, nlen = struct.unpack_from("<III", buf, off)
        name = buf[off + 12: off + 12 + nlen].decode("utf-16-le", "replace")
        out.append((action, name))
        if nxt == 0:
            break
        off += nxt
    return out


def parse_storage_descriptor(buf: bytes) -> Optional[dict]:
    """Decode a STORAGE_DEVICE_DESCRIPTOR returned by IOCTL_STORAGE_QUERY_PROPERTY."""
    if len(buf) < 36:
        return None
    (_ver, _size, _dtype, _dmod, removable, _cq,
     vo, po, ro, so, bus, _raw) = struct.unpack_from("<IIBBBBIIIIII", buf, 0)

    def text(off):
        if off == 0 or off >= len(buf):
            return ""
        end = buf.find(b"\x00", off)
        return buf[off: len(buf) if end < 0 else end].decode("ascii", "ignore").strip()

    return {"vendor": text(vo), "product": text(po), "revision": text(ro),
            "serial": text(so), "bus": bus, "removable": bool(removable)}


def make_device_key(vendor, product, serial, volume_serial) -> str:
    serial = (serial or "").strip()
    if serial and set(serial) != {"0"}:
        return f"{vendor}|{product}|{serial}"
    return f"{vendor}|{product}|vol:{volume_serial}"


def scan_drive(root: str, cancelled: Callable[[], bool] = lambda: False):
    """Walk a drive read-only. Returns (entries, truncated, error_count)."""
    entries, errors, truncated = [], 0, False
    stack = [""]
    while stack and not truncated:
        if cancelled():
            break
        rel_dir = stack.pop()
        path = full_path(root, rel_dir)
        try:
            with os.scandir(path) as it:
                for e in it:
                    rel = f"{rel_dir}/{e.name}" if rel_dir else e.name
                    if is_noise(rel):
                        continue
                    try:
                        is_dir = e.is_dir(follow_symlinks=False)
                        st = e.stat(follow_symlinks=False)
                    except OSError:
                        errors += 1
                        continue
                    entries.append((rel, 0 if is_dir else st.st_size, st.st_mtime, is_dir))
                    if is_dir:
                        stack.append(rel)
                    if len(entries) >= MAX_SCAN_ENTRIES:
                        truncated = True
                        break
        except OSError:
            errors += 1
    return entries, truncated, errors


# ============================================================================
# Windows API layer (ctypes only; safe to import on other platforms)
# ============================================================================
if IS_WIN:
    from ctypes import wintypes

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _INVALID = ctypes.c_void_p(-1).value
    _k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                 ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    _k32.CreateFileW.restype = wintypes.HANDLE
    _k32.DeviceIoControl.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p,
                                     wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                                     ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
    _k32.DeviceIoControl.restype = wintypes.BOOL
    _k32.ReadDirectoryChangesW.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                                           wintypes.BOOL, wintypes.DWORD,
                                           ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
                                           ctypes.c_void_p]
    _k32.ReadDirectoryChangesW.restype = wintypes.BOOL
    _k32.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    _k32.CancelIoEx.restype = wintypes.BOOL
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.CloseHandle.restype = wintypes.BOOL
    _k32.GetLogicalDrives.restype = wintypes.DWORD
    _k32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
    _k32.GetDriveTypeW.restype = wintypes.UINT
    _k32.GetVolumeInformationW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD,
                                           ctypes.POINTER(wintypes.DWORD),
                                           ctypes.POINTER(wintypes.DWORD),
                                           ctypes.POINTER(wintypes.DWORD),
                                           wintypes.LPWSTR, wintypes.DWORD]
    _k32.GetVolumeInformationW.restype = wintypes.BOOL
    _k32.GetDiskFreeSpaceExW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_ulonglong),
                                         ctypes.POINTER(ctypes.c_ulonglong),
                                         ctypes.POINTER(ctypes.c_ulonglong)]
    _k32.GetDiskFreeSpaceExW.restype = wintypes.BOOL

BUS_TYPE_USB = 7
IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400
NOTIFY_FILTER = 0x1 | 0x2 | 0x8 | 0x10 | 0x40  # name, dir name, size, last write, creation


def current_drive_letters() -> set:
    if not IS_WIN:
        return set()
    mask = _k32.GetLogicalDrives()
    return {chr(65 + i) for i in range(26) if mask & (1 << i)}


def drive_type(letter: str) -> int:
    return _k32.GetDriveTypeW(f"{letter}:\\") if IS_WIN else 0


def query_storage_device(letter: str) -> Optional[dict]:
    if not IS_WIN:
        return None
    handle = _k32.CreateFileW(f"\\\\.\\{letter}:", 0, 3, None, 3, 0, None)
    if handle is None or handle == _INVALID:
        return None
    try:
        query = struct.pack("<IIB3x", 0, 0, 0)  # StorageDeviceProperty, PropertyStandardQuery
        inbuf = ctypes.create_string_buffer(query, len(query))
        out = ctypes.create_string_buffer(1024)
        returned = wintypes.DWORD(0)
        ok = _k32.DeviceIoControl(handle, IOCTL_STORAGE_QUERY_PROPERTY, inbuf, len(query),
                                  out, 1024, ctypes.byref(returned), None)
        return parse_storage_descriptor(out.raw[:returned.value]) if ok else None
    finally:
        _k32.CloseHandle(handle)


def collect_drive_info(letter: str) -> Optional[dict]:
    """Return details for a USB-attached drive letter, or None if it is not USB storage."""
    if not IS_WIN:
        return None
    desc = query_storage_device(letter)
    if not desc or desc["bus"] != BUS_TYPE_USB:
        return None
    root = f"{letter}:\\"
    label, fs = ctypes.create_unicode_buffer(261), ctypes.create_unicode_buffer(261)
    vol_serial, _maxlen, _flags = wintypes.DWORD(0), wintypes.DWORD(0), wintypes.DWORD(0)
    have_vol = _k32.GetVolumeInformationW(root, label, 261, ctypes.byref(vol_serial),
                                          ctypes.byref(_maxlen), ctypes.byref(_flags), fs, 261)
    avail, total, free = ctypes.c_ulonglong(0), ctypes.c_ulonglong(0), ctypes.c_ulonglong(0)
    have_space = _k32.GetDiskFreeSpaceExW(root, ctypes.byref(avail), ctypes.byref(total),
                                          ctypes.byref(free))
    vol_text = f"{vol_serial.value:08X}" if have_vol else ""
    vendor, product = desc["vendor"], desc["product"]
    return {
        "letter": letter, "root": root, "vendor": vendor, "product": product,
        "revision": desc["revision"], "serial": desc["serial"], "volume_serial": vol_text,
        "label": label.value if have_vol else "", "fs": fs.value if have_vol else "",
        "total": total.value if have_space else None,
        "free": avail.value if have_space else None,
        "key": make_device_key(vendor, product, desc["serial"], vol_text),
        "name": (f"{vendor} {product}").strip() or "USB storage device",
    }


class DirWatcher(threading.Thread):
    """Live directory watcher built on ReadDirectoryChangesW (no polling)."""

    def __init__(self, root: str, callback: Callable[[int, str], None], subtree=True):
        super().__init__(daemon=True, name=f"watch-{root}")
        self.root, self.callback, self.subtree = root, callback, subtree
        self._stop_evt = threading.Event()
        self._handle = None

    def run(self):
        if not IS_WIN:
            return
        handle = _k32.CreateFileW(self.root, 0x1, 7, None, 3, 0x02000000, None)
        if handle is None or handle == _INVALID:
            return
        self._handle = handle
        buf = ctypes.create_string_buffer(65536)
        returned = wintypes.DWORD(0)
        try:
            while not self._stop_evt.is_set():
                ok = _k32.ReadDirectoryChangesW(handle, buf, len(buf), self.subtree,
                                                NOTIFY_FILTER, ctypes.byref(returned), None, None)
                if not ok:
                    break  # cancelled, or the drive was removed
                if returned.value == 0:
                    self.callback(0, "")  # buffer overflow: some changes were missed
                    continue
                for action, rel in parse_notify_buffer(buf.raw[:returned.value]):
                    self.callback(action, rel)
        finally:
            self._handle = None
            _k32.CloseHandle(handle)

    def stop(self):
        self._stop_evt.set()
        handle = self._handle
        if handle and IS_WIN:
            _k32.CancelIoEx(handle, None)


class DeviceEventFilter(QAbstractNativeEventFilter):
    """Receives WM_DEVICECHANGE volume arrival/removal broadcasts from Windows."""
    WM_DEVICECHANGE, ARRIVAL, REMOVED, DEVTYP_VOLUME = 0x0219, 0x8000, 0x8004, 0x2

    def __init__(self, callback: Callable[[bool, list], None]):
        super().__init__()
        self.callback = callback

    def nativeEventFilter(self, event_type, message):
        try:
            if IS_WIN and bytes(event_type) == b"windows_generic_MSG":
                msg = wintypes.MSG.from_address(int(message))
                if (msg.message == self.WM_DEVICECHANGE and msg.lParam
                        and msg.wParam in (self.ARRIVAL, self.REMOVED)):
                    raw = ctypes.string_at(msg.lParam, 20)
                    size, devtype, _res, mask, _flags = struct.unpack("<IIIIH", raw[:18])
                    if size >= 20 and devtype == self.DEVTYP_VOLUME:
                        letters = [chr(65 + i) for i in range(26) if mask & (1 << i)]
                        self.callback(msg.wParam == self.ARRIVAL, letters)
        except Exception:  # never let a bad message break the Qt event loop
            log.exception("device event parsing failed")
        return False, 0


def set_autostart(enabled: bool) -> bool:
    if not IS_WIN:
        return False
    import winreg
    if getattr(sys, "frozen", False):
        cmd = f'"{sys.executable}" --minimized'
    else:
        py = Path(sys.executable)
        exe = py.with_name("pythonw.exe") if py.with_name("pythonw.exe").exists() else py
        cmd = f'"{exe}" "{Path(__file__).resolve()}" --minimized'
    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                         r"Software\Microsoft\Windows\CurrentVersion\Run", 0,
                         winreg.KEY_SET_VALUE)
    try:
        if enabled:
            winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, cmd)
        else:
            try:
                winreg.DeleteValue(key, APP_NAME)
            except FileNotFoundError:
                pass
    finally:
        winreg.CloseKey(key)
    return True


RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def autostart_status() -> Optional[str]:
    """The command Windows will run at sign-in for Portnix, or None if not registered."""
    if not IS_WIN:
        return None
    import winreg
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_READ)
        try:
            return winreg.QueryValueEx(key, APP_NAME)[0]
        finally:
            winreg.CloseKey(key)
    except OSError:
        return None


def system_prefers_light() -> bool:
    if not IS_WIN:
        return False
    import winreg
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                             r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
        try:
            return winreg.QueryValueEx(key, "AppsUseLightTheme")[0] == 1
        finally:
            winreg.CloseKey(key)
    except OSError:
        return False


# ============================================================================
# Background recording: turns raw file-system events into logged activity
# ============================================================================
class Recorder(QThread):
    """Consumes file-system events from watchers, settles them, logs them to the database.

    USB drive events are logged as what they are: files that appeared on / changed on /
    disappeared from the USB drive. PC-folder events are only logged when a new file there
    matches a file on a connected USB drive (same name and size, confirmed with SHA-256
    when possible), because that is the evidence that it was copied from the USB.
    """
    logged = pyqtSignal(dict)

    def __init__(self, db: Database):
        super().__init__()
        self.db = db
        self.q: queue.Queue = queue.Queue()
        self._lock = threading.RLock()
        self.usb_roots: dict = {}   # root -> (device_key, device_name)
        self.usb_index: dict = {}   # (name_lower, size) -> [(device_key, rel, root)]
        self.pending: dict = {}
        self.rename_old: dict = {}
        self.recent_matches: dict = {}

    # registration (called from other threads) ----------------------------
    def register_usb(self, root, key, name):
        with self._lock:
            self.usb_roots[root] = (key, name)

    def unregister_usb(self, root):
        with self._lock:
            info = self.usb_roots.pop(root, None)
            if info:
                key = info[0]
                for k in list(self.usb_index):
                    kept = [c for c in self.usb_index[k] if c[0] != key]
                    if kept:
                        self.usb_index[k] = kept
                    else:
                        del self.usb_index[k]
            for k in [k for k in self.pending if k[1] == root]:
                del self.pending[k]

    def set_usb_files(self, key, root, entries):
        with self._lock:
            for k in list(self.usb_index):
                self.usb_index[k] = [c for c in self.usb_index[k] if c[0] != key]
                if not self.usb_index[k]:
                    del self.usb_index[k]
            for rel, size, _m, is_dir in entries:
                if not is_dir and size and size > 0:
                    name = norm(rel).rsplit("/", 1)[-1].lower()
                    self.usb_index.setdefault((name, size), []).append((key, norm(rel), root))

    def stop(self):
        self.q.put(None)

    # thread body ---------------------------------------------------------
    def run(self):
        while True:
            try:
                item = self.q.get(timeout=0.5)
            except queue.Empty:
                item = False
            if item is None:
                break
            try:
                if item:
                    self._handle(item)
                self._process_pending()
            except Exception:
                log.exception("recorder error")

    def _log(self, kind, key, dname, path, size, detail=""):
        row = self.db.add_file_event(now_str(), key, dname, kind, path, size, detail)
        self.logged.emit(row)

    def _handle(self, item):
        if item[0] == "overflow":
            _, root = item
            info = self.usb_roots.get(root)
            if info:
                self._log("warning", info[0], info[1], root, None,
                          "Too many changes at once; some file activity may not have been recorded.")
            return
        _, source, root, action, rel = item
        rel = norm(rel)
        if not rel:
            return
        now = time.time()
        key = (source, root, rel)
        if source == "usb":
            if root not in self.usb_roots or is_noise(rel):
                return
            if action == 1:
                self.pending[key] = {"kind": "created", "due": now + SETTLE_SECONDS, "size": -1}
            elif action == 3:
                if key in self.pending:
                    self.pending[key]["due"] = now + SETTLE_SECONDS
                else:
                    self.pending[key] = {"kind": "modified", "due": now + SETTLE_SECONDS, "size": -1}
            elif action == 2:
                self.pending.pop(key, None)
                self._usb_deleted(root, rel)
            elif action == 4:
                self.rename_old[root] = rel
            elif action == 5:
                self._usb_renamed(root, self.rename_old.pop(root, None), rel)
        else:  # PC folder
            if action in (1, 3, 5) and not is_noise(rel):
                self.pending[key] = {"kind": "pc", "due": now + SETTLE_SECONDS, "size": -1}

    def _usb_deleted(self, root, rel):
        key, name = self.usb_roots[root]
        self.db.snapshot_delete(key, rel)
        self._log("usb_deleted", key, name, rel, None, f"{root}{rel.replace('/', os.sep)}")

    def _usb_renamed(self, root, old, new):
        info = self.usb_roots.get(root)
        if not info or is_noise(new):
            return
        key, name = info
        if old:
            self.db.snapshot_delete(key, old)
        try:
            st = os.stat(full_path(root, new))
            self.db.snapshot_upsert(key, new, 0 if statmod.S_ISDIR(st.st_mode) else st.st_size,
                                    st.st_mtime, statmod.S_ISDIR(st.st_mode))
            size = st.st_size
        except OSError:
            size = None
        self._log("usb_renamed", key, name, new, size, f"{old or '?'} -> {new}")

    def _process_pending(self):
        now = time.time()
        for key, p in list(self.pending.items()):
            if p["due"] > now:
                continue
            source, root, rel = key
            path = full_path(root, rel)
            try:
                st = os.stat(path)
            except OSError:
                self.pending.pop(key, None)  # vanished (or drive removed) before it settled
                continue
            is_dir = statmod.S_ISDIR(st.st_mode)
            if not is_dir and st.st_size != p["size"]:
                p["size"], p["due"] = st.st_size, now + SETTLE_SECONDS  # still being written
                continue
            del self.pending[key]
            if source == "usb":
                self._finalize_usb(root, rel, p["kind"], st, is_dir)
            elif not is_dir:
                self._finalize_pc(path, st)

    def _finalize_usb(self, root, rel, kind, st, is_dir):
        info = self.usb_roots.get(root)
        if not info:
            return
        key, name = info
        if is_dir and kind == "modified":
            return  # directory timestamps change whenever contents change
        self.db.snapshot_upsert(key, rel, 0 if is_dir else st.st_size, st.st_mtime, is_dir)
        if not is_dir and st.st_size > 0:
            with self._lock:
                self.usb_index.setdefault((rel.rsplit("/", 1)[-1].lower(), st.st_size), []).append(
                    (key, rel, root))
        label = "usb_created" if kind == "created" else "usb_modified"
        detail = "Folder" if is_dir else ""
        self._log(label, key, name, rel, None if is_dir else st.st_size,
                  detail or f"{root}{rel.replace('/', os.sep)}")

    def _finalize_pc(self, path, st):
        size = st.st_size
        if size <= 0:
            return
        recent = self.recent_matches.get(path)
        if recent and recent == (size, int(st.st_mtime)) :
            return
        with self._lock:
            cands = list(self.usb_index.get((os.path.basename(path).lower(), size), []))
        cands = [c for c in cands if c[2] in self.usb_roots]
        if not cands:
            return
        pc_hash = sha256_file(path)
        match, confirmed = cands[0], False
        if pc_hash:
            for cand in cands:
                if sha256_file(full_path(cand[2], cand[1])) == pc_hash:
                    match, confirmed = cand, True
                    break
            if not confirmed:
                return  # same name and size but different content: not a copy
        key, rel, root = match
        dname = self.usb_roots[root][1]
        how = "SHA-256 identical" if confirmed else "same name and size (file too large to hash)"
        extra = f" (+{len(cands) - 1} other candidates)" if len(cands) > 1 and not confirmed else ""
        self.recent_matches[path] = (size, int(st.st_mtime))
        self._log("copied_from_usb", key, dname, path, size,
                  f"Matches {root}{rel.replace('/', os.sep)} on {dname}: {how}{extra}")


# ============================================================================
# Workers and the monitor that ties detection, watchers and recording together
# ============================================================================
class WorkerSignals(QObject):
    info = pyqtSignal(str, object, int)
    scan_done = pyqtSignal(str, str, object, str)


class InfoWorker(QRunnable):
    def __init__(self, letter, attempt):
        super().__init__()
        self.letter, self.attempt = letter, attempt
        self.signals = WorkerSignals()

    def run(self):
        try:
            info = collect_drive_info(self.letter)
        except Exception:
            log.exception("drive info failed for %s", self.letter)
            info = None
        self.signals.info.emit(self.letter, info, self.attempt)


class ScanWorker(QRunnable):
    def __init__(self, db: Database, info: dict):
        super().__init__()
        self.db, self.info, self.cancel = db, info, False
        self.signals = WorkerSignals()

    def run(self):
        key, root = self.info["key"], self.info["root"]
        try:
            entries, truncated, errors = scan_drive(root, lambda: self.cancel)
            if self.cancel:
                self.signals.scan_done.emit(key, root, None, "Scan cancelled (drive removed).")
                return
            summary = self._store(key, entries, truncated, errors)
            self.signals.scan_done.emit(key, root, entries, summary)
        except Exception as exc:
            log.exception("scan failed")
            self.signals.scan_done.emit(key, root, None, f"Scan failed: {exc}")

    def _store(self, key, entries, truncated, errors) -> str:
        name = self.db.display_name(key)
        first = self.db.get_scan(key) is None
        prev = {} if first else self.db.get_snapshot(key)
        ts = now_str()
        files = sum(1 for e in entries if not e[3])
        folders = len(entries) - files
        rows = []
        if first:
            note = f"{files} files and {folders} folders indexed"
            rows.append((ts, key, name, "initial_scan", self.info["root"], None, note))
        else:
            added, removed, changed = diff_snapshots(prev, entries)
            cur = {norm(r): s for r, s, _m, d in entries if not d}
            for kind, paths in (("new_since_last", added), ("removed_since_last", removed),
                                ("modified_since_last", changed)):
                for p in paths[:2000]:
                    rows.append((ts, key, name, kind, p, cur.get(p), "Found by comparing with last scan"))
        if truncated:
            rows.append((ts, key, name, "warning", self.info["root"], None,
                         f"Drive has more than {MAX_SCAN_ENTRIES} items; the tree is partial."))
        self.db.replace_snapshot(key, entries)
        self.db.set_scan(key, len(entries), truncated)
        if rows:
            self.db.add_file_events_bulk(rows)
        return f"{files} files, {folders} folders" + (f", {errors} unreadable" if errors else "")


class Monitor(QObject):
    changed = pyqtSignal()
    notify = pyqtSignal(str, str, str)  # setting key, title, text

    def __init__(self, db: Database, recorder: Recorder):
        super().__init__()
        self.db, self.recorder = db, recorder
        self.connected: dict = {}    # letter -> info
        self.watchers: dict = {}     # root -> DirWatcher
        self.pc_watchers: dict = {}  # folder -> DirWatcher
        self.scans: dict = {}        # letter -> ScanWorker
        self.probing: set = set()
        self.checked: set = set()    # letters already examined while present
        self.pool = QThreadPool.globalInstance()
        self.last_scan_summary: dict = {}
        self._shut_down = False
        self.safety_timer = QTimer(self)
        self.safety_timer.timeout.connect(self.safety_check)
        recorder.logged.connect(self._on_logged)

    # lifecycle -----------------------------------------------------------
    def start(self):
        self._check_previous_session()
        self.db.set_setting("last_alive", now_str())
        self.db.add_file_event(now_str(), None, None, "monitor_started", APP_NAME, None,
                               f"Portnix {APP_VERSION} started monitoring")
        self.restart_pc_watchers()
        self.safety_check()
        self.safety_timer.start(30000)

    def _check_previous_session(self):
        started = self.db.list_file_events(kind="monitor_started", limit=1)
        stopped = self.db.list_file_events(kind="monitor_stopped", limit=1)
        if started and (not stopped or stopped[0]["id"] < started[0]["id"]):
            last = self.db.get_setting("last_alive") or started[0]["ts"]
            self.db.add_file_event(
                now_str(), None, None, "unclean_exit", APP_NAME, None,
                "The previous Portnix session did not exit normally: it was ended from Task Manager, "
                f"crashed, or the PC lost power. It was last seen running at {last}. "
                "USB activity between then and now was not recorded.")

    def shutdown(self):
        if self._shut_down:
            return
        self._shut_down = True
        self.safety_timer.stop()
        for w in list(self.watchers.values()) + list(self.pc_watchers.values()):
            w.stop()
        for s in self.scans.values():
            s.cancel = True
        self.recorder.stop()
        self.recorder.wait(3000)
        try:
            self.db.add_file_event(now_str(), None, None, "monitor_stopped", APP_NAME, None,
                                   "Portnix stopped monitoring (USB activity is not recorded while it is not running)")
        except sqlite3.Error:
            pass

    # PC folder watching ---------------------------------------------------
    def restart_pc_watchers(self):
        for w in self.pc_watchers.values():
            w.stop()
        self.pc_watchers.clear()
        for folder in self.db.get_watch_folders():
            if not os.path.isdir(folder):
                continue
            root = folder if folder.endswith(os.sep) else folder + os.sep
            w = DirWatcher(root, self._make_callback("pc", root))
            w.start()
            self.pc_watchers[folder] = w
        self.changed.emit()

    def _make_callback(self, source, root):
        def cb(action, rel):
            if action == 0:
                self.recorder.q.put(("overflow", root))
            else:
                self.recorder.q.put(("fs", source, root, action, rel))
        return cb

    # detection -------------------------------------------------------------
    def on_volume_event(self, arrived: bool, letters: list):
        for letter in letters:
            if arrived:
                self.checked.discard(letter)
                self._probe(letter, 0, delay=700)
            else:
                self._removed(letter)

    def safety_check(self):
        """Low-frequency backstop: catches anything the device broadcasts missed."""
        self.db.set_setting("last_alive", now_str())  # heartbeat, used to spot a killed process
        present = current_drive_letters()
        for letter in list(self.connected):
            if letter not in present:
                self._removed(letter)
        self.checked &= present
        for letter in sorted(present - self.checked - set(self.connected) - self.probing):
            if drive_type(letter) in (2, 3):
                self._probe(letter, 0, delay=0)
            else:
                self.checked.add(letter)

    def _probe(self, letter, attempt, delay):
        if letter in self.connected or letter in self.probing:
            return
        self.probing.add(letter)
        QTimer.singleShot(delay, lambda: self._run_probe(letter, attempt))

    def _run_probe(self, letter, attempt):
        worker = InfoWorker(letter, attempt)
        worker.signals.info.connect(self._on_info)
        self._workers_keepalive = getattr(self, "_workers_keepalive", [])
        self._workers_keepalive.append(worker.signals)
        self.pool.start(worker)

    def _on_info(self, letter, info, attempt):
        self.probing.discard(letter)
        if info is None:
            if attempt < 2 and letter in current_drive_letters():
                self._probe(letter, attempt + 1, delay=1500)  # volume may not be ready yet
            else:
                self.checked.add(letter)
            return
        if letter in self.connected:
            return
        self.checked.add(letter)
        self._arrived(info)

    def _arrived(self, info):
        letter, root, key = info["letter"], info["root"], info["key"]
        previous_count, trusted = 0, False
        known = {d["device_key"]: d for d in self.db.list_devices()}
        if key in known:
            previous_count = known[key]["connect_count"]
            trusted = bool(known[key]["trusted"])
        is_new = self.db.upsert_device(info)
        self.connected[letter] = info
        name = self.db.display_name(key)
        self.recorder.register_usb(root, key, name)
        note = "First time this device has been seen" if is_new else \
            f"Previously seen device (connected {previous_count + 1} times)"
        if not trusted:
            note += "; not marked as trusted"
        self.db.add_plug_event("connected", info, note)
        watcher = DirWatcher(root, self._make_callback("usb", root))
        watcher.start()
        self.watchers[root] = watcher
        self._start_scan(letter)
        size = fmt_size(info["total"])
        self.notify.emit("notify_connect", "USB device connected",
                         f"{name} ({letter}:) - {size}")
        if is_new:
            self.notify.emit("notify_new_device", "New USB device",
                             f"{name} has never been seen on this PC before.")
        self.changed.emit()

    def _removed(self, letter):
        info = self.connected.pop(letter, None)
        self.checked.discard(letter)
        if not info:
            return
        root, key = info["root"], info["key"]
        watcher = self.watchers.pop(root, None)
        if watcher:
            watcher.stop()
        scan = self.scans.pop(letter, None)
        if scan:
            scan.cancel = True
        self.recorder.unregister_usb(root)
        self.db.touch_device(key)
        self.db.add_plug_event("disconnected", info, "")
        self.notify.emit("notify_disconnect", "USB device removed",
                         f"{self.db.display_name(key)} ({letter}:)")
        self.changed.emit()

    # scanning ---------------------------------------------------------------
    def _start_scan(self, letter):
        info = self.connected.get(letter)
        if not info:
            return
        old = self.scans.get(letter)
        if old:
            old.cancel = True
        worker = ScanWorker(self.db, info)
        worker.signals.scan_done.connect(self._on_scan_done)
        self._scan_signals = getattr(self, "_scan_signals", [])
        self._scan_signals.append(worker.signals)
        self.scans[letter] = worker
        self.pool.start(worker)

    def rescan(self, key):
        for letter, info in self.connected.items():
            if info["key"] == key:
                self._start_scan(letter)
                return True
        return False

    def _on_scan_done(self, key, root, entries, summary):
        self.last_scan_summary[key] = summary
        if entries is not None and root in self.recorder.usb_roots:
            self.recorder.set_usb_files(key, root, entries)
        self.changed.emit()

    def refresh_names(self):
        for info in self.connected.values():
            self.recorder.register_usb(info["root"], info["key"], self.db.display_name(info["key"]))

    def connected_keys(self) -> set:
        return {i["key"] for i in self.connected.values()}

    def _on_logged(self, row):
        if row["kind"] == "copied_from_usb":
            self.notify.emit("notify_copy", "File copied from USB",
                             f"{os.path.basename(row['path'])} was copied to this PC.")
        self.changed.emit()


# ============================================================================
# Styling and reusable widgets
# ============================================================================
STYLE = """
* { font-family: "Segoe UI", sans-serif; font-size: @fs; color: @text; }
QMainWindow, QWidget#page { background: @bg; }
QDialog { background: @bg; }
QScrollArea { background: transparent; border: none; }
QScrollArea > QWidget > QWidget { background: transparent; }
QToolTip { background: @panel; color: @text; border: 1px solid @border; padding: 4px; }
QFrame#sidebar { background: @sidebar; border-right: 1px solid @border; }
QLabel#logo { font-size: 22px; font-weight: 700; }
QLabel#tag { color: @muted; font-size: 11px; }
QPushButton#nav { text-align: left; padding: 10px 14px; border: none; border-radius: 10px;
    color: @muted; background: transparent; font-size: @fsnav; }
QPushButton#nav:hover { background: @panel; color: @text; }
QPushButton#nav:checked { background: @panel; color: @cyan; border-left: 3px solid @accent; }
QFrame#card { background: @panel; border: 1px solid @border; border-radius: 14px; }
QLabel#title { font-size: 24px; font-weight: 700; }
QLabel#subtitle, QLabel#muted { color: @muted; }
QLabel#cardTitle { color: @muted; font-size: 12px; }
QLabel#cardValue { font-size: 26px; font-weight: 700; }
QLabel#section { font-size: 15px; font-weight: 600; }
QPushButton { background: @hover; border: 1px solid @border; border-radius: 8px; padding: 7px 14px; }
QPushButton:hover { border-color: @accent; }
QPushButton:disabled { color: @muted; background: @panel; }
QPushButton#primary { background: @accent; border: none; color: @onaccent; font-weight: 600; }
QPushButton#primary:hover { background: @cyan; }
QLineEdit, QComboBox { background: @bg; border: 1px solid @border; border-radius: 8px; padding: 6px 10px; }
QLineEdit:focus, QComboBox:focus { border-color: @accent; }
QComboBox QAbstractItemView { background: @panel; border: 1px solid @border; selection-background-color: @select; }
QCheckBox { spacing: 10px; }
QCheckBox::indicator { width: 18px; height: 18px; border-radius: 5px; border: 1px solid @border; background: @bg; }
QCheckBox::indicator:checked { background: @accent; border-color: @accent; }
QTableWidget, QTreeWidget, QListWidget { background: @panel; border: 1px solid @border; border-radius: 10px;
    gridline-color: @border; alternate-background-color: @alt; }
QTableWidget::item:selected, QTreeWidget::item:selected, QListWidget::item:selected { background: @select; }
QHeaderView::section { background: @hover; color: @muted; padding: 7px; border: none; border-bottom: 1px solid @border; }
QScrollBar:vertical { background: transparent; width: 10px; }
QScrollBar::handle:vertical { background: @border; border-radius: 5px; min-height: 24px; }
QScrollBar:horizontal { background: transparent; height: 10px; }
QScrollBar::handle:horizontal { background: @border; border-radius: 5px; min-width: 24px; }
QScrollBar::add-line, QScrollBar::sub-line { height: 0; width: 0; }
QMenu { background: @panel; border: 1px solid @border; padding: 4px; }
QMenu::item { padding: 6px 18px; border-radius: 6px; }
QMenu::item:selected { background: @hover; }
"""
_DARK = dict(bg="#12151a", sidebar="#0d1014", panel="#1a1e25", hover="#222732", border="#272d38",
             text="#e7eaf0", muted="#8a93a3", alt="#1d222a", select="#24405e", ok="#34d399",
             warn="#fbbf24", danger="#f87171", orange="#fb923c", onaccent="#06121f")
THEMES = {
    "dark": _DARK,
    "midnight": dict(_DARK, bg="#000000", sidebar="#000000", panel="#0b0b0d", hover="#16161a",
                     border="#222226", alt="#101013", select="#1d3550"),
    "light": dict(bg="#f3f5f9", sidebar="#e8ecf3", panel="#ffffff", hover="#eef1f6", border="#d3d9e3",
                  text="#1b2230", muted="#5b6677", alt="#f6f8fb", select="#cfe3ff", ok="#12805c",
                  warn="#a16207", danger="#c62828", orange="#c2570c", onaccent="#ffffff"),
}
ACCENTS = {
    "Blue": {"dark": ("#3b9eff", "#22d3ee"), "light": ("#2563eb", "#0891b2")},
    "Cyan": {"dark": ("#22d3ee", "#67e8f9"), "light": ("#0891b2", "#0e7490")},
    "Green": {"dark": ("#34d399", "#6ee7b7"), "light": ("#059669", "#047857")},
    "Purple": {"dark": ("#a78bfa", "#c4b5fd"), "light": ("#7c3aed", "#6d28d9")},
    "Orange": {"dark": ("#fb923c", "#fdba74"), "light": ("#ea580c", "#c2410c")},
}


def resolve_theme(name: str) -> str:
    if name == "system":
        return "light" if system_prefers_light() else "dark"
    return name if name in THEMES else "dark"


def build_style(theme="dark", accent="Blue", font_size=13) -> str:
    theme = resolve_theme(theme)
    pal = THEMES[theme]
    acc, hi = ACCENTS.get(accent, ACCENTS["Blue"])["light" if theme == "light" else "dark"]
    COL.update(ok=pal["ok"], muted=pal["muted"], warn=pal["warn"], danger=pal["danger"],
               orange=pal["orange"])
    tokens = {"@" + k: v for k, v in pal.items()}
    tokens.update({"@accent": acc, "@cyan": hi, "@fs": f"{font_size}px", "@fsnav": f"{font_size + 1}px"})
    out = STYLE
    for token, value in sorted(tokens.items(), key=lambda kv: -len(kv[0])):
        out = out.replace(token, value)
    return out


def apply_theme(app, db) -> None:
    try:
        size = max(11, min(18, int(db.get_setting("font_size", "13"))))
    except ValueError:
        size = 13
    app.setStyleSheet(build_style(db.get_setting("theme", "dark"), db.get_setting("accent", "Blue"), size))


def make_icon() -> QIcon:
    pm = QPixmap(64, 64)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor("#3b9eff"))
    p.drawRoundedRect(4, 4, 56, 56, 14, 14)
    p.setPen(QColor("#06121f"))
    font = QFont("Segoe UI", 30)
    font.setBold(True)
    p.setFont(font)
    p.drawText(pm.rect(), Qt.AlignmentFlag.AlignCenter, "P")
    p.end()
    return QIcon(pm)


class SortItem(QTableWidgetItem):
    def __init__(self, text, key=None):
        super().__init__(text)
        self._key = text.lower() if key is None else key

    def __lt__(self, other):
        try:
            return self._key < other._key
        except (AttributeError, TypeError):
            return super().__lt__(other)


def make_table(columns) -> QTableWidget:
    t = QTableWidget(0, len(columns))
    t.setHorizontalHeaderLabels(columns)
    t.setAlternatingRowColors(True)
    t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    t.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    t.verticalHeader().hide()
    t.horizontalHeader().setStretchLastSection(True)
    t.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    t.setWordWrap(False)
    return t


def fill_table(t: QTableWidget, rows):
    """rows: list of rows; a cell is text or (text, sort_key[, color])."""
    t.setSortingEnabled(False)
    t.setRowCount(len(rows))
    for r, row in enumerate(rows):
        for c, cell in enumerate(row):
            text, key, color = (cell, None, None) if isinstance(cell, str) else \
                (cell[0], cell[1], cell[2] if len(cell) > 2 else None)
            item = SortItem(text, key)
            if color:
                item.setForeground(QBrush(QColor(color)))
            t.setItem(r, c, item)
    t.resizeColumnsToContents()
    for c in range(t.columnCount() - 1):
        t.setColumnWidth(c, min(t.columnWidth(c) + 16, 420))
    t.setSortingEnabled(True)


class PasswordDialog(QDialog):
    """Small always-on-top password prompt (optionally with a confirmation field)."""

    def __init__(self, parent, title, message, confirm=False, error=""):
        super().__init__(parent)
        self.confirm = confirm
        self.setWindowTitle(title)
        self.setWindowFlag(Qt.WindowType.WindowStaysOnTopHint, True)
        self.setMinimumWidth(400)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 18, 20, 18)
        lay.setSpacing(10)
        msg = QLabel(message)
        msg.setWordWrap(True)
        lay.addWidget(msg)
        self.edit = QLineEdit()
        self.edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.edit.setPlaceholderText("Password")
        lay.addWidget(self.edit)
        self.edit2 = None
        if confirm:
            self.edit2 = QLineEdit()
            self.edit2.setEchoMode(QLineEdit.EchoMode.Password)
            self.edit2.setPlaceholderText("Confirm password")
            lay.addWidget(self.edit2)
        show = QCheckBox("Show password")
        show.toggled.connect(self._show)
        lay.addWidget(show)
        self.err = QLabel(error)
        self.err.setWordWrap(True)
        self.err.setStyleSheet(f"color: {COL['danger']};")
        lay.addWidget(self.err)
        row = QHBoxLayout()
        row.addStretch(1)
        cancel, ok = QPushButton("Cancel"), QPushButton("OK")
        ok.setObjectName("primary")
        ok.setDefault(True)
        cancel.clicked.connect(self.reject)
        ok.clicked.connect(self.accept)
        row.addWidget(cancel)
        row.addWidget(ok)
        lay.addLayout(row)

    def _show(self, on):
        mode = QLineEdit.EchoMode.Normal if on else QLineEdit.EchoMode.Password
        self.edit.setEchoMode(mode)
        if self.edit2:
            self.edit2.setEchoMode(mode)

    def accept(self):
        if self.confirm:
            if len(self.edit.text()) < MIN_PASSWORD_LEN:
                self.err.setText(f"Use at least {MIN_PASSWORD_LEN} characters.")
                return
            if self.edit.text() != self.edit2.text():
                self.err.setText("The two passwords do not match.")
                return
        super().accept()

    def get_password(self):
        """Run the dialog. Returns the text, or None if cancelled."""
        QTimer.singleShot(0, lambda: (self.raise_(), self.activateWindow(), self.edit.setFocus()))
        if self.exec() != QDialog.DialogCode.Accepted:
            return None
        return self.edit.text()


class Card(QFrame):
    def __init__(self):
        super().__init__()
        self.setObjectName("card")


class StatCard(Card):
    def __init__(self, title, value="-", sub=""):
        super().__init__()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 14, 18, 14)
        lay.setSpacing(3)
        self.t, self.v, self.s = QLabel(title), QLabel(value), QLabel(sub)
        self.t.setObjectName("cardTitle")
        self.v.setObjectName("cardValue")
        self.s.setObjectName("muted")
        self.s.setWordWrap(True)
        for w in (self.t, self.v, self.s):
            lay.addWidget(w)

    def set(self, value, sub=""):
        self.v.setText(value)
        self.s.setText(sub)


def header(title, subtitle="") -> QWidget:
    w = QWidget()
    lay = QVBoxLayout(w)
    lay.setContentsMargins(0, 0, 0, 0)
    lay.setSpacing(2)
    a = QLabel(title)
    a.setObjectName("title")
    lay.addWidget(a)
    if subtitle:
        b = QLabel(subtitle)
        b.setObjectName("subtitle")
        b.setWordWrap(True)
        lay.addWidget(b)
    return w


def page_layout(page: QWidget, spacing=14) -> QVBoxLayout:
    page.setObjectName("page")
    lay = QVBoxLayout(page)
    lay.setContentsMargins(26, 22, 26, 22)
    lay.setSpacing(spacing)
    return lay


# ============================================================================
# Pages
# ============================================================================
class FilterTablePage(QWidget):
    LIMITS = [("Newest 1,000", 1000), ("Newest 5,000", 5000), ("Newest 20,000", 20000), ("All", None)]

    def __init__(self, title, subtitle, columns, fetch, filters=None):
        super().__init__()
        self.fetch, self.columns = fetch, columns
        lay = page_layout(self)
        lay.addWidget(header(title, subtitle))
        bar = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search...")
        bar.addWidget(self.search, 1)
        self.combo = None
        if filters:
            self.combo = QComboBox()
            for label, value in filters:
                self.combo.addItem(label, value)
            bar.addWidget(self.combo)
            self.combo.currentIndexChanged.connect(self.reload)
        self.limit_combo = QComboBox()
        for label, value in self.LIMITS:
            self.limit_combo.addItem(label, value)
        self.limit_combo.setCurrentIndex(1)
        self.limit_combo.currentIndexChanged.connect(self.reload)
        bar.addWidget(self.limit_combo)
        export = QPushButton("Export all as CSV")
        export.clicked.connect(self.export_csv)
        bar.addWidget(export)
        lay.addLayout(bar)
        self.table = make_table(columns)
        lay.addWidget(self.table, 1)
        self.count = QLabel("")
        self.count.setObjectName("muted")
        lay.addWidget(self.count)
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self.reload)
        self.search.textChanged.connect(lambda _t: self._timer.start(250))

    def _current_filter(self):
        return self.combo.currentData() if self.combo else None

    def reload(self):
        rows = self.fetch(self.search.text().strip(), self._current_filter(),
                          self.limit_combo.currentData())
        fill_table(self.table, rows)
        self.count.setText(f"{len(rows)} entries shown. Everything is kept permanently; "
                           "use 'All' or export to see older entries.")

    def export_csv(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export CSV", "portnix_export.csv", "CSV (*.csv)")
        if not path:
            return
        rows = self.fetch(self.search.text().strip(), self._current_filter(), None)
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as fh:
                w = csv.writer(fh)
                w.writerow(self.columns)
                for row in rows:
                    w.writerow([csv_safe(c if isinstance(c, str) else c[0]) for c in row])
        except OSError as exc:
            QMessageBox.warning(self, APP_NAME, f"Could not write the file:\n{exc}")


class DashboardPage(QWidget):
    def __init__(self, db: Database, monitor: Monitor):
        super().__init__()
        self.db, self.monitor = db, monitor
        lay = page_layout(self, 16)
        lay.addWidget(header("Dashboard", "Live view of USB activity on this PC."))
        row = QHBoxLayout()
        row.setSpacing(14)
        self.c_status = StatCard("Monitoring", "Active")
        self.c_conn = StatCard("USB drives connected now", "0")
        self.c_plug = StatCard("Plug events today", "0")
        self.c_file = StatCard("File events today", "0")
        for c in (self.c_status, self.c_conn, self.c_plug, self.c_file):
            row.addWidget(c, 1)
        lay.addLayout(row)
        lay.addWidget(self._title("Recent USB plug events"))
        self.plugs = make_table(["Time", "Event", "Device", "Drive", "Note"])
        lay.addWidget(self.plugs, 1)
        lay.addWidget(self._title("Recent file activity"))
        self.files = make_table(["Time", "Activity", "Device", "File", "Size"])
        lay.addWidget(self.files, 1)

    @staticmethod
    def _title(text):
        label = QLabel(text)
        label.setObjectName("section")
        return label

    def reload(self):
        m = self.monitor
        self.c_status.set("Active", f"Watching {len(m.pc_watchers)} PC folder(s) for copies")
        names = ", ".join(f"{i['letter']}: {self.db.display_name(i['key'])}" for i in m.connected.values())
        self.c_conn.set(str(len(m.connected)), names or "No USB storage connected")
        self.c_plug.set(str(self.db.count_today("plug_events")))
        self.c_file.set(str(self.db.count_today("file_events")))
        fill_table(self.plugs, plug_rows(self.db.list_plug_events(limit=8)))
        fill_table(self.files, file_rows(self.db.list_file_events(limit=8)))


def plug_rows(events):
    rows = []
    for e in events:
        color = COL["ok"] if e["event_type"] == "connected" else COL["muted"]
        rows.append([e["ts"], (e["event_type"].capitalize(), None, color), e["device_name"] or "",
                     f"{e['drive']}:" if e["drive"] else "", e["note"] or ""])
    return rows


def file_rows(events):
    rows = []
    for e in events:
        rows.append([e["ts"], (KIND_LABELS.get(e["kind"], e["kind"]), None, kind_color(e["kind"])),
                     e["device_name"] or "", e["path"],
                     (fmt_size(e["size"]), e["size"] if e["size"] is not None else -1)])
    return rows


class DevicesPage(QWidget):
    COLS = ["Status", "Trust", "Name", "Vendor / Product", "Serial", "Drive", "Filesystem",
            "Capacity", "First seen", "Last seen", "Times seen", "Device ID"]

    def __init__(self, db, monitor, show_tree: Callable[[str], None]):
        super().__init__()
        self.db, self.monitor, self.show_tree = db, monitor, show_tree
        lay = page_layout(self)
        lay.addWidget(header("USB Devices", "Every USB storage device Portnix has seen on this PC. "
                             "Unavailable details are left blank, never guessed. Mark devices you "
                             "recognise as trusted so unknown ones stand out."))
        bar = QHBoxLayout()
        for text, fn in (("Rename...", self.rename), ("Trust / untrust", self.toggle_trust),
                         ("View drive tree", self.view_tree), ("Rescan drive", self.rescan)):
            b = QPushButton(text)
            b.clicked.connect(fn)
            bar.addWidget(b)
        bar.addStretch(1)
        lay.addLayout(bar)
        self.table = make_table(self.COLS)
        lay.addWidget(self.table, 1)

    def reload(self):
        connected = self.monitor.connected_keys()
        rows = []
        for d in self.db.list_devices():
            on = d["device_key"] in connected
            trusted = bool(d["trusted"])
            rows.append([
                ("Connected" if on else "Not connected", None, COL["ok"] if on else COL["muted"]),
                ("Trusted" if trusted else "Unknown", None, COL["ok"] if trusted else COL["warn"]),
                d["friendly_name"] or d["name"], f"{d['vendor'] or ''} {d['product'] or ''}".strip(),
                d["serial"] or "", f"{d['last_drive']}:" if d["last_drive"] else "", d["last_fs"] or "",
                (fmt_size(d["total_bytes"]), d["total_bytes"] or -1), d["first_seen"], d["last_seen"],
                (str(d["connect_count"]), d["connect_count"]), d["device_key"]])
        fill_table(self.table, rows)

    def selected_key(self) -> Optional[str]:
        r = self.table.currentRow()
        item = self.table.item(r, len(self.COLS) - 1) if r >= 0 else None
        return item.text() if item else None

    def rename(self):
        key = self.selected_key()
        if not key:
            return
        current = self.db.display_name(key)
        text, ok = QInputDialog.getText(self, "Friendly name", "Name for this device:", text=current)
        if ok:
            self.db.set_friendly_name(key, text.strip())
            self.monitor.refresh_names()
            self.reload()

    def toggle_trust(self):
        key = self.selected_key()
        if not key:
            return
        current = next((bool(d["trusted"]) for d in self.db.list_devices() if d["device_key"] == key), False)
        self.db.set_trusted(key, not current)
        self.reload()

    def view_tree(self):
        key = self.selected_key()
        if key:
            self.show_tree(key)

    def rescan(self):
        key = self.selected_key()
        if key and not self.monitor.rescan(key):
            QMessageBox.information(self, APP_NAME, "That device is not connected right now.")


class TreePage(QWidget):
    def __init__(self, db, monitor):
        super().__init__()
        self.db, self.monitor = db, monitor
        lay = page_layout(self)
        lay.addWidget(header("Drive Tree", "Folder and file structure of a USB drive, as of its last scan. "
                             "Portnix only reads the drive; it never changes it."))
        bar = QHBoxLayout()
        self.combo = QComboBox()
        self.combo.setMinimumWidth(320)
        self.combo.currentIndexChanged.connect(self.load_tree)
        bar.addWidget(self.combo, 1)
        rescan = QPushButton("Rescan")
        rescan.clicked.connect(self.rescan)
        export = QPushButton("Export tree as text...")
        export.clicked.connect(self.export_text)
        bar.addWidget(rescan)
        bar.addWidget(export)
        lay.addLayout(bar)
        self.info = QLabel("")
        self.info.setObjectName("muted")
        lay.addWidget(self.info)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Name", "Size", "Modified"])
        self.tree.setAlternatingRowColors(True)
        self.tree.setColumnWidth(0, 460)
        lay.addWidget(self.tree, 1)

    def reload_devices(self, select_key=None):
        current = select_key or self.combo.currentData()
        self.combo.blockSignals(True)
        self.combo.clear()
        connected = self.monitor.connected_keys()
        for d in self.db.list_devices():
            tag = " (connected)" if d["device_key"] in connected else ""
            self.combo.addItem(f"{d['friendly_name'] or d['name']}{tag}", d["device_key"])
        idx = self.combo.findData(current) if current else -1
        self.combo.setCurrentIndex(idx if idx >= 0 else (0 if self.combo.count() else -1))
        self.combo.blockSignals(False)
        self.load_tree()

    def load_tree(self):
        self.tree.clear()
        key = self.combo.currentData()
        if not key:
            self.info.setText("No USB devices recorded yet.")
            return
        scan = self.db.get_scan(key)
        entries = self.db.get_snapshot_entries(key)
        if not scan:
            self.info.setText("This drive has not been scanned yet.")
            return
        files = sum(1 for e in entries if not e[3])
        note = " (partial: drive is very large)" if scan["truncated"] else ""
        self.info.setText(f"Last scanned {scan['last_scan']}  |  {files} files, "
                          f"{len(entries) - files} folders{note}")
        items = {"": self.tree.invisibleRootItem()}
        shown = 0
        for rel, size, mtime, is_dir in entries:  # sorted by path: parents come first
            if shown >= TREE_NODE_LIMIT:
                QTreeWidgetItem(self.tree, [f"... {len(entries) - shown} more (use Export for the full tree)"])
                break
            rel = norm(rel)
            parent_path = rel.rsplit("/", 1)[0] if "/" in rel else ""
            parent = items.get(parent_path, self.tree.invisibleRootItem())
            item = QTreeWidgetItem(parent, [rel.rsplit("/", 1)[-1], "" if is_dir else fmt_size(size),
                                            fmt_mtime(mtime)])
            if is_dir:
                items[rel] = item
            shown += 1
        for i in range(self.tree.topLevelItemCount()):
            if self.tree.topLevelItem(i).childCount():
                self.tree.topLevelItem(i).setExpanded(False)

    def rescan(self):
        key = self.combo.currentData()
        if key and not self.monitor.rescan(key):
            QMessageBox.information(self, APP_NAME, "That device is not connected right now.")

    def export_text(self):
        key = self.combo.currentData()
        if not key:
            return
        entries = self.db.get_snapshot_entries(key)
        name = self.db.display_name(key)
        path, _ = QFileDialog.getSaveFileName(self, "Export tree", f"{name}_tree.txt", "Text (*.txt)")
        if not path:
            return
        scan = self.db.get_scan(key)
        title = f"{name}  (scanned {scan['last_scan'] if scan else 'unknown'})"
        try:
            Path(path).write_text(build_tree_text(title, entries), encoding="utf-8")
        except OSError as exc:
            QMessageBox.warning(self, APP_NAME, f"Could not write the file:\n{exc}")


THEME_CHOICES = [("Follow Windows", "system"), ("Dark", "dark"), ("Midnight (pure black)", "midnight"),
                 ("Light", "light")]
SIZE_CHOICES = [("Small", "12"), ("Medium", "13"), ("Large", "15")]


class SettingsPage(QWidget):
    def __init__(self, db: Database, monitor: Monitor, on_change: Callable[[str], None]):
        super().__init__()
        self.db, self.monitor, self.on_change = db, monitor, on_change
        self.boxes: dict = {}
        self.authenticate = lambda message, action: True  # replaced by MainWindow
        outer = page_layout(self, 12)
        outer.addWidget(header("Settings", "Changes are saved automatically."))
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        inner = QWidget()
        lay = QVBoxLayout(inner)
        lay.setContentsMargins(0, 0, 8, 0)
        lay.setSpacing(14)
        scroll.setWidget(inner)
        outer.addWidget(scroll, 1)

        appearance = self._card("Appearance")
        appearance.layout().addLayout(self._combo_row("Theme", THEME_CHOICES, "theme", "dark"))
        appearance.layout().addLayout(self._combo_row("Accent colour", [(a, a) for a in ACCENTS],
                                                      "accent", "Blue"))
        appearance.layout().addLayout(self._combo_row("Text size", SIZE_CHOICES, "font_size", "13"))
        lay.addWidget(appearance)

        sec = self._card("Security")
        warn = QLabel("A master password is required to exit Portnix from the tray and, optionally, to "
                      "open its window. Only a salted hash is stored. There is no recovery: if you forget "
                      "it, the only reset is deleting Portnix's database, which erases the history. "
                      "It cannot stop someone ending the process in Task Manager, but Portnix will record "
                      "that it did not exit normally the next time it starts.")
        warn.setObjectName("muted")
        warn.setWordWrap(True)
        sec.layout().addWidget(warn)
        self.pw_status = QLabel("")
        sec.layout().addWidget(self.pw_status)
        self._check(sec, "lock_window", "Also require the password to open the window from the tray")
        row = QHBoxLayout()
        self.pw_set_btn, self.pw_remove_btn = QPushButton(""), QPushButton("Remove password...")
        self.pw_set_btn.clicked.connect(self.set_or_change_password)
        self.pw_remove_btn.clicked.connect(self.remove_password)
        row.addWidget(self.pw_set_btn)
        row.addWidget(self.pw_remove_btn)
        row.addStretch(1)
        sec.layout().addLayout(row)
        lay.addWidget(sec)

        notif = self._card("Notifications")
        self._check(notif, "silent_mode", "Silent mode: show no pop-up notifications at all "
                    "(monitoring and logging carry on as normal)")
        for key, label in (("notify_connect", "A USB drive is connected"),
                           ("notify_disconnect", "A USB drive is removed"),
                           ("notify_new_device", "A device never seen before is plugged in"),
                           ("notify_copy", "A file looks like it was copied from USB to this PC")):
            self._check(notif, key, label)
        lay.addWidget(notif)

        behavior = self._card("Behavior")
        self._check(behavior, "minimize_to_tray", "Keep running in the system tray when the window is closed")
        self._check(behavior, "autostart", "Start Portnix when I sign in to Windows")
        self.startup_label = QLabel("")
        self.startup_label.setObjectName("muted")
        self.startup_label.setWordWrap(True)
        behavior.layout().addWidget(self.startup_label)
        lay.addWidget(behavior)

        history = self._card("History and log files")
        info = QLabel("Every USB event and file event is saved permanently in Portnix's database and "
                      "can always be viewed on the history pages, even after a restart. In addition, "
                      "each event is appended to a monthly CSV log file you can open in Excel.")
        info.setObjectName("muted")
        info.setWordWrap(True)
        history.layout().addWidget(info)
        self._check(history, "log_enabled", "Write every event to the CSV log files automatically")
        self.log_label = QLabel("")
        self.log_label.setWordWrap(True)
        history.layout().addWidget(self.log_label)
        row = QHBoxLayout()
        for text, fn in (("Open log folder", self.open_log_folder), ("Change folder...", self.change_log_folder),
                         ("Back up database...", self.backup_db)):
            b = QPushButton(text)
            b.clicked.connect(fn)
            row.addWidget(b)
        row.addStretch(1)
        history.layout().addLayout(row)
        lay.addWidget(history)

        watch = self._card("PC folders watched for files copied from USB")
        self.folders = QListWidget()
        self.folders.setMaximumHeight(130)
        watch.layout().addWidget(self.folders)
        row = QHBoxLayout()
        add, rem = QPushButton("Add folder..."), QPushButton("Remove selected")
        add.clicked.connect(self.add_folder)
        rem.clicked.connect(self.remove_folder)
        row.addWidget(add)
        row.addWidget(rem)
        row.addStretch(1)
        watch.layout().addLayout(row)
        lay.addWidget(watch)
        lay.addStretch(1)
        self.reload()

    # building blocks ---------------------------------------------------------
    def _card(self, title):
        card = Card()
        lay = QVBoxLayout(card)
        lay.setContentsMargins(18, 14, 18, 14)
        lay.setSpacing(10)
        t = QLabel(title)
        t.setObjectName("section")
        lay.addWidget(t)
        return card

    def _check(self, card, key, label):
        box = QCheckBox(label)
        box.setChecked(self.db.get_bool(key))
        box.toggled.connect(lambda on, k=key: self._toggle(k, on))
        self.boxes[key] = box
        card.layout().addWidget(box)

    def _combo_row(self, label, items, key, default):
        row = QHBoxLayout()
        row.addWidget(QLabel(label))
        row.addStretch(1)
        combo = QComboBox()
        for text, value in items:
            combo.addItem(text, value)
        combo.setCurrentIndex(max(0, combo.findData(self.db.get_setting(key, default))))
        combo.currentIndexChanged.connect(lambda _i, k=key, c=combo: self._set(k, c.currentData()))
        row.addWidget(combo)
        return row

    def _set(self, key, value):
        self.db.set_setting(key, str(value))
        self.on_change(key)

    def _toggle(self, key, on):
        if key == "autostart":
            try:
                set_autostart(on)
            except OSError as exc:
                QMessageBox.warning(self, APP_NAME, f"Could not change the Windows startup entry:\n{exc}")
                box = self.boxes[key]
                box.blockSignals(True)
                box.setChecked(not on)
                box.blockSignals(False)
                return
        self.db.set_bool(key, on)
        self._refresh_labels()
        self.on_change(key)

    def reload(self):
        """Re-read stored values (used when something changed outside this page)."""
        for key, box in self.boxes.items():
            box.blockSignals(True)
            box.setChecked(self.db.get_bool(key))
            box.blockSignals(False)
        self._refresh_labels()
        self._load_folders()

    def _refresh_labels(self):
        self.log_label.setText(f"Log folder: {log_directory(self.db)}")
        has_pw = has_master_password(self.db)
        self.pw_status.setText("Master password: set" if has_pw else "Master password: not set")
        self.pw_set_btn.setText("Change password..." if has_pw else "Set master password...")
        self.pw_remove_btn.setEnabled(has_pw)
        self.boxes["lock_window"].setEnabled(has_pw)
        cmd = autostart_status()
        if not IS_WIN:
            self.startup_label.setText("Windows startup is only available on Windows.")
        elif cmd:
            self.startup_label.setText(f"Startup entry is registered: {cmd}")
        else:
            self.startup_label.setText("Startup entry is not registered.")

    # password -----------------------------------------------------------------
    def _ask_new_password(self):
        return PasswordDialog(self, "Master password", "Choose a master password. Write it down somewhere "
                              "safe: Portnix cannot recover it.", confirm=True).get_password()

    def set_or_change_password(self):
        if has_master_password(self.db) and not self.authenticate(
                "Enter the current master password.", "change the password"):
            return
        password = self._ask_new_password()
        if password:
            set_master_password(self.db, password)
            self._refresh_labels()
            self.on_change("password")

    def remove_password(self):
        if not self.authenticate("Enter the master password to remove it.", "remove the password"):
            return
        clear_master_password(self.db)
        self._refresh_labels()
        self.on_change("password")

    # actions -------------------------------------------------------------------
    def open_log_folder(self):
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(log_directory(self.db))))

    def change_log_folder(self):
        path = QFileDialog.getExistingDirectory(self, "Folder for log files", str(log_directory(self.db)))
        if path:
            self.db.set_setting("log_dir", os.path.normpath(path))
            self._refresh_labels()

    def backup_db(self):
        default = f"portnix_backup_{dt.date.today():%Y%m%d}.db"
        path, _ = QFileDialog.getSaveFileName(self, "Back up database", default, "Database (*.db)")
        if path:
            try:
                self.db.backup(path)
                QMessageBox.information(self, APP_NAME, "Backup saved.")
            except (sqlite3.Error, OSError) as exc:
                QMessageBox.warning(self, APP_NAME, f"Backup failed:\n{exc}")

    def _load_folders(self):
        self.folders.clear()
        self.folders.addItems(self.db.get_watch_folders())

    def add_folder(self):
        path = QFileDialog.getExistingDirectory(self, "Folder to watch")
        if path:
            path = os.path.normpath(path)
            current = self.db.get_watch_folders()
            if path not in current:
                self.db.set_watch_folders(current + [path])
                self._load_folders()
                self.monitor.restart_pc_watchers()

    def remove_folder(self):
        item = self.folders.currentItem()
        if item:
            self.db.set_watch_folders([f for f in self.db.get_watch_folders() if f != item.text()])
            self._load_folders()
            self.monitor.restart_pc_watchers()


class AboutPage(QWidget):
    def __init__(self):
        super().__init__()
        lay = page_layout(self, 16)
        lay.addWidget(header(APP_NAME, TAGLINE))
        card = Card()
        cl = QVBoxLayout(card)
        cl.setContentsMargins(18, 14, 18, 14)
        for text in (
            f"Version {APP_VERSION}",
            f"Data is stored locally in {data_dir()}. Portnix works offline.",
            "What Portnix can prove: a USB storage device was connected or removed, and files "
            "appeared on, changed on or disappeared from a USB drive while it was connected.",
            "What it can only suggest: a PC file is flagged as 'copied from USB' when a new file "
            "in a watched folder is identical (SHA-256) to a file on a connected USB drive. "
            "Windows does not tell Portnix which program or person performed an action.",
            "Portnix only reads from USB drives. It never modifies them or runs anything on them.",
        ):
            label = QLabel(text)
            label.setWordWrap(True)
            cl.addWidget(label)
        lay.addWidget(card)
        lay.addStretch(1)


# ============================================================================
# Main window and tray
# ============================================================================
class MainWindow(QMainWindow):
    NAV = [("dashboard", "Dashboard"), ("devices", "USB Devices"), ("files", "File Activity"),
           ("tree", "Drive Tree"), ("plugs", "Plug History"), ("settings", "Settings"),
           ("about", "About")]

    def __init__(self, db: Database, monitor: Monitor):
        super().__init__()
        self.db, self.monitor = db, monitor
        self.quitting = False
        self._tip_shown = False
        self._fail_count = 0
        self._locked_until = 0.0
        self.setWindowTitle(f"{APP_NAME} - {TAGLINE}")
        self.setWindowIcon(make_icon())
        self.setMinimumSize(900, 580)
        self.resize(1180, 740)

        self.dashboard = DashboardPage(db, monitor)
        self.devices = DevicesPage(db, monitor, self.show_tree_for)
        self.files = FilterTablePage(
            "File Activity", "Files written to, changed on or removed from USB drives, plus files that "
            "look copied from USB to this PC.",
            ["Time", "Activity", "Device", "File", "Size", "Details"],
            self._fetch_files,
            [("All activity", None)] + [(v, k) for k, v in KIND_LABELS.items()])
        self.tree = TreePage(db, monitor)
        self.plugs = FilterTablePage(
            "Plug History", "When USB storage devices were connected and removed.",
            ["Time", "Event", "Device", "Drive", "Label", "Filesystem", "Capacity", "Note"],
            self._fetch_plugs, [("All events", None), ("Connected", "connected"),
                                ("Disconnected", "disconnected")])
        self.settings = SettingsPage(db, monitor, self._settings_changed)
        self.settings.authenticate = self.authenticate
        self.about = AboutPage()
        self.pages = {"dashboard": self.dashboard, "devices": self.devices, "files": self.files,
                      "tree": self.tree, "plugs": self.plugs, "settings": self.settings,
                      "about": self.about}

        self.stack = QStackedWidget()
        self.index = {k: self.stack.addWidget(p) for k, p in self.pages.items()}
        central = QWidget()
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        root.addWidget(self._sidebar())
        root.addWidget(self.stack, 1)
        self.setCentralWidget(central)

        self._refresh_timer = QTimer(self)
        self._refresh_timer.setSingleShot(True)
        self._refresh_timer.timeout.connect(self._auto_refresh)
        monitor.changed.connect(lambda: self._refresh_timer.start(500))
        monitor.notify.connect(self._notify)
        self._tray()
        self.navigate("dashboard")

    def _sidebar(self) -> QFrame:
        side = QFrame()
        side.setObjectName("sidebar")
        side.setFixedWidth(210)
        lay = QVBoxLayout(side)
        lay.setContentsMargins(12, 20, 12, 16)
        lay.setSpacing(6)
        logo = QLabel(APP_NAME)
        logo.setObjectName("logo")
        tag = QLabel("USB activity monitor")
        tag.setObjectName("tag")
        lay.addWidget(logo)
        lay.addWidget(tag)
        lay.addSpacing(16)
        self.buttons = {}
        for key, label in self.NAV:
            b = QPushButton(label)
            b.setObjectName("nav")
            b.setCheckable(True)
            b.setAutoExclusive(True)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.clicked.connect(lambda _c=False, k=key: self.navigate(k))
            self.buttons[key] = b
            lay.addWidget(b)
        lay.addStretch(1)
        self.status = QLabel("Monitoring active")
        self.status.setObjectName("muted")
        lay.addWidget(self.status)
        return side

    def _tray(self):
        self.tray = QSystemTrayIcon(make_icon(), self)
        menu = QMenu()
        act_open = QAction("Open Portnix", self)
        act_open.triggered.connect(self.restore)
        act_status = QAction("Monitoring: active", self)
        act_status.setEnabled(False)
        self.act_silent = QAction("Silent mode (no pop-ups)", self)
        self.act_silent.setCheckable(True)
        self.act_silent.setChecked(self.db.get_bool("silent_mode"))
        self.act_silent.toggled.connect(self._set_silent)
        act_quit = QAction("Exit", self)
        act_quit.triggered.connect(self.quit_app)
        for a in (act_open, act_status, self.act_silent):
            menu.addAction(a)
        menu.addSeparator()
        menu.addAction(act_quit)
        self._tray_menu, self._tray_actions = menu, (act_open, act_status, act_quit)
        self.tray.setContextMenu(menu)
        self.tray.setToolTip(f"{APP_NAME} - monitoring USB devices")
        self.tray.activated.connect(
            lambda r: self.restore() if r in (QSystemTrayIcon.ActivationReason.Trigger,
                                              QSystemTrayIcon.ActivationReason.DoubleClick) else None)
        self.tray.show()

    def _set_silent(self, on):
        self.db.set_bool("silent_mode", on)
        self.settings.reload()

    def _settings_changed(self, key):
        if key in ("theme", "accent", "font_size"):
            apply_theme(QApplication.instance(), self.db)
            self.refresh_current()
        elif key == "silent_mode":
            self.act_silent.blockSignals(True)
            self.act_silent.setChecked(self.db.get_bool("silent_mode"))
            self.act_silent.blockSignals(False)

    # data fetchers ---------------------------------------------------------
    def _fetch_files(self, search, kind, limit=UI_ROW_LIMIT):
        rows = []
        for e in self.db.list_file_events(search, kind, limit):
            rows.append([e["ts"], (KIND_LABELS.get(e["kind"], e["kind"]), None, kind_color(e["kind"])),
                         e["device_name"] or "", e["path"],
                         (fmt_size(e["size"]), e["size"] if e["size"] is not None else -1),
                         e["detail"] or ""])
        return rows

    def _fetch_plugs(self, search, etype, limit=UI_ROW_LIMIT):
        rows = []
        for e in self.db.list_plug_events(search, etype, limit):
            color = COL["ok"] if e["event_type"] == "connected" else COL["muted"]
            rows.append([e["ts"], (e["event_type"].capitalize(), None, color), e["device_name"] or "",
                         f"{e['drive']}:" if e["drive"] else "", e["label"] or "", e["fs"] or "",
                         (fmt_size(e["total_bytes"]), e["total_bytes"] or -1), e["note"] or ""])
        return rows

    # navigation ------------------------------------------------------------
    def navigate(self, key):
        self.stack.setCurrentIndex(self.index[key])
        self.buttons[key].setChecked(True)
        self.current = key
        self.refresh_current()

    def show_tree_for(self, key):
        self.navigate("tree")
        self.tree.reload_devices(select_key=key)

    def _auto_refresh(self):
        if self.current not in ("settings", "about"):  # don't disturb a page being edited
            self.refresh_current()

    def refresh_current(self):
        page = self.pages[self.current]
        if page is self.tree:
            self.tree.reload_devices()
        elif hasattr(page, "reload"):
            page.reload()
        n = len(self.monitor.connected)
        self.status.setText(f"Monitoring active\n{n} USB drive{'s' if n != 1 else ''} connected")

    # notifications / tray / lifecycle -----------------------------------------
    def _notify(self, setting, title, text):
        if self.db.get_bool("silent_mode"):
            return
        if self.db.get_bool(setting):
            self.tray.showMessage(title, text, QSystemTrayIcon.MessageIcon.Information, 6000)

    def restore(self):
        if not self.isVisible() and has_master_password(self.db) and self.db.get_bool("lock_window"):
            if not self.authenticate("Enter the master password to open Portnix.", "open the window"):
                return
            self.db.add_file_event(now_str(), None, None, "app_unlocked", APP_NAME, None,
                                   "Window opened with the master password")
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def closeEvent(self, event):
        if session_ending():  # Windows is logging off / shutting down: never block it
            self.quitting = True
            event.accept()
            QApplication.quit()
            return
        if not self.quitting and self.db.get_bool("minimize_to_tray") and self.tray.isVisible():
            event.ignore()
            self.hide()
            if not self._tip_shown and not self.db.get_bool("silent_mode"):
                self._tip_shown = True
                self.tray.showMessage(APP_NAME, "Still monitoring in the system tray. "
                                      "Right-click the icon to exit.",
                                      QSystemTrayIcon.MessageIcon.Information, 4000)
            return
        event.ignore()
        self.quit_app()

    # password gate -------------------------------------------------------------
    def _prompt(self, message, error=""):
        dialog = PasswordDialog(self if self.isVisible() else None, APP_NAME, message, error=error)
        return dialog.get_password()

    def authenticate(self, message, action) -> bool:
        """Ask for the master password (3 tries, then a growing lock-out). True if allowed."""
        if not has_master_password(self.db):
            return True
        remaining = self._locked_until - time.time()
        if remaining > 0:
            QMessageBox.warning(None, APP_NAME,
                                f"Too many wrong attempts. Try again in {int(remaining) + 1} seconds.")
            return False
        error = ""
        for tries_left in (2, 1, 0):
            password = self._prompt(message, error)
            if password is None:
                return False
            if check_master_password(self.db, password):
                self._fail_count = 0
                return True
            self._fail_count += 1
            self.db.add_file_event(now_str(), None, None, "auth_failed", APP_NAME, None,
                                   f"Wrong master password entered when trying to {action}")
            error = f"Wrong password. {tries_left} attempt(s) left."
        rounds = max(1, self._fail_count // 3)
        self._locked_until = time.time() + min(600, 30 * 2 ** (rounds - 1))
        return False

    def quit_app(self, _checked=False) -> bool:
        if not session_ending() and not self.authenticate(
                "Enter the master password to exit Portnix.", "exit Portnix"):
            return False
        self.quitting = True
        self.tray.hide()
        QApplication.quit()
        return True


# ============================================================================
# Entry point
# ============================================================================
def main() -> int:
    logging.basicConfig(filename=str(data_dir() / "portnix.log"), level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    sys.excepthook = lambda t, v, tb: log.error("unhandled", exc_info=(t, v, tb))

    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setQuitOnLastWindowClosed(False)
    app.setStyleSheet(build_style())

    lock = QLockFile(str(data_dir() / "portnix.lock"))
    if not lock.tryLock(100):
        QMessageBox.information(None, APP_NAME, "Portnix is already running (check the system tray).")
        return 0
    try:
        db = Database(data_dir() / "portnix.db")
    except (sqlite3.Error, RuntimeError) as exc:
        QMessageBox.critical(None, APP_NAME, f"Could not open the database:\n{exc}")
        return 1

    logger = ActivityLogger(db)
    db.sink = logger.write
    apply_theme(app, db)
    if db.get_bool("autostart"):
        try:
            set_autostart(True)  # keep the startup entry pointing at the current location
        except OSError:
            log.warning("could not refresh the startup entry")
    recorder = Recorder(db)
    monitor = Monitor(db, recorder)
    window = MainWindow(db, monitor)
    event_filter = DeviceEventFilter(monitor.on_volume_event)
    if IS_WIN:
        app.installNativeEventFilter(event_filter)
    app.aboutToQuit.connect(monitor.shutdown)

    recorder.start()
    monitor.start()
    if "--minimized" not in sys.argv:
        window.restore()
    code = app.exec()
    db.close()
    lock.unlock()
    return code


if __name__ == "__main__":
    sys.exit(main())