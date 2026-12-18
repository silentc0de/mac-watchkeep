#!/usr/bin/env python3
"""Verify append-only logs and emit metadata-only findings."""
import argparse
import hashlib
import json
import os
import re
import sqlite3
import stat
import sys
from contextlib import closing
from pathlib import Path

CHUNK = 1024 * 1024
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")


class UnstableFile(Exception):
    pass


def file_stamp(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_uid,
            info.st_gid, info.st_mode, info.st_nlink, info.st_mtime_ns,
            info.st_ctime_ns)


def inspect_file(path, uid, checkpoint=None, known=None):
    # O_NONBLOCK avoids hanging on a FIFO before we can reject it with fstat.
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid or
                info.st_mode & 0o022 or info.st_nlink != 1):
            raise PermissionError("untrusted log metadata")
        stamp = file_stamp(info)
        if known and stamp == tuple(known["stamp"]):
            digest = known["sha256"]
            prefix = digest
        else:
            whole = hashlib.sha256()
            prefix_hash = hashlib.sha256()
            remaining = info.st_size
            prefix_remaining = 0 if checkpoint is None else checkpoint
            while remaining:
                data = stream.read(min(CHUNK, remaining))
                if not data:
                    raise UnstableFile
                whole.update(data)
                if prefix_remaining:
                    prefix_hash.update(data[:prefix_remaining])
                    prefix_remaining -= min(len(data), prefix_remaining)
                remaining -= len(data)
            digest = whole.hexdigest()
            prefix = prefix_hash.hexdigest()
        if (file_stamp(os.fstat(stream.fileno())) != stamp or
                file_stamp(os.stat(path, follow_symlinks=False)) != stamp):
            raise UnstableFile
    return {"stamp": stamp, "sha256": digest}, prefix


def check(path, uid, baseline, rotated):
    if baseline is None:
        return inspect_file(path, uid)[0], None
    old = baseline["stamp"]
    current, prefix = inspect_file(path, uid, old[2], baseline)
    new = current["stamp"]
    if new[:2] != tuple(old[:2]):
        if rotated:
            try:
                archive, archive_prefix = inspect_file(rotated, uid, old[2], baseline)
            except FileNotFoundError:
                return baseline, "replacement_without_verified_rotation"
            if (archive["stamp"][:2] == tuple(old[:2]) and archive["stamp"][2] >= old[2]
                    and archive_prefix == baseline["sha256"]):
                return current, None
        return baseline, "replacement_without_verified_rotation"
    if new[2] < old[2]:
        return baseline, "truncated"
    if prefix != baseline["sha256"]:
        return baseline, "previous_bytes_changed"
    return current, None


def load_config(path):
    with open(path, encoding="utf-8") as stream:
        entries = json.load(stream)
    if not isinstance(entries, dict) or not entries:
        raise ValueError("expected a nonempty object mapping labels to log definitions")
    for label, entry in entries.items():
        if not LABEL.fullmatch(label) or not isinstance(entry, dict):
            raise ValueError("invalid log label or definition")
        if set(entry) - {"path", "uid", "rotated"} or type(entry.get("uid")) is not int or entry["uid"] < 0:
            raise ValueError(f"{label}: specify an owner uid and supported fields")
        for key in ("path", "rotated"):
            if key == "rotated" and key not in entry:
                continue
            value = entry.get(key)
            if not isinstance(value, str) or not Path(value).is_absolute() or ".." in Path(value).parts:
                raise ValueError(f"{label}: use an absolute, canonical {key}")
        if entry.get("rotated") == entry["path"]:
            raise ValueError(f"{label}: rotation path must differ from active path")
    return entries


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["enroll", "check", "alerts"])
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--state", required=True, type=Path, help="SQLite file in a private directory")
    parser.add_argument("--after", type=int, default=0, help="show alert IDs greater than this")
    parser.add_argument("--quiet", action="store_true", help="store alerts without printing them")
    args = parser.parse_args()
    os.umask(0o077)
    config = load_config(args.config)
    config_id = hashlib.sha256(json.dumps(config, sort_keys=True).encode()).hexdigest()
    directory = args.state.parent.stat()
    if directory.st_uid != os.geteuid() or directory.st_mode & 0o077:
        parser.error("state directory must be owned by the monitor and inaccessible to other accounts")
    if args.mode != "enroll" and not args.state.exists():
        parser.error("baseline missing; investigate before enrolling")
    if args.state.exists() or args.state.is_symlink():
        info = args.state.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            parser.error("unsafe state file")
    with closing(sqlite3.connect(args.state, isolation_level=None)) as db:
        db.execute("BEGIN IMMEDIATE")
        if args.mode == "enroll":
            db.execute("CREATE TABLE IF NOT EXISTS config (digest TEXT NOT NULL)")
            if db.execute("SELECT 1 FROM config").fetchone():
                parser.error("baseline already enrolled")
            db.execute("CREATE TABLE baseline (label TEXT PRIMARY KEY, snapshot TEXT NOT NULL, issue TEXT)")
            db.execute("""CREATE TABLE alerts (id INTEGER PRIMARY KEY, created_at TEXT NOT NULL
                DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')), label TEXT NOT NULL, issue TEXT NOT NULL)""")
            for label, entry in config.items():
                snapshot, _ = inspect_file(entry["path"], entry["uid"])
                db.execute("INSERT INTO baseline VALUES (?, ?, NULL)", (label, json.dumps(snapshot)))
            db.execute("INSERT INTO config VALUES (?)", (config_id,))
            db.commit()
            return 0
        if db.execute("SELECT digest FROM config").fetchone() != (config_id,):
            parser.error("configuration differs from enrollment")
        any_issue = False
        if args.mode == "check":
            for label, entry in config.items():
                snapshot, previous = db.execute(
                    "SELECT snapshot, issue FROM baseline WHERE label=?", (label,)).fetchone()
                baseline = json.loads(snapshot)
                updated = baseline
                issue = None
                for _ in range(3):
                    try:
                        updated, issue = check(entry["path"], entry["uid"], baseline, entry.get("rotated"))
                        break
                    except UnstableFile:
                        issue = "file_changed_during_scan"
                    except FileNotFoundError:
                        issue = "missing"
                        break
                    except OSError:
                        issue = "read_or_metadata_violation"
                        break
                if issue and issue != previous:
                    db.execute("INSERT INTO alerts (label, issue) VALUES (?, ?)", (label, issue))
                any_issue |= issue is not None
                db.execute("UPDATE baseline SET snapshot=?, issue=? WHERE label=?",
                           (json.dumps(updated), issue, label))
        rows = [] if args.quiet else db.execute(
            "SELECT id, created_at, label, issue FROM alerts WHERE id>? ORDER BY id",
            (args.after,)).fetchall()
        db.commit()
    for row in rows:
        print(json.dumps(dict(zip(("id", "created_at", "label", "issue"), row))))
    return 2 if any_issue else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, sqlite3.Error, UnstableFile) as error:
        print(f"Integrity monitor could not complete ({type(error).__name__}).", file=sys.stderr)
        sys.exit(1)
