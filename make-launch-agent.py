#!/usr/bin/env python3
"""Generate a user-scoped launchd job for an enrolled integrity monitor."""
import argparse
import os
import plistlib
import sys
from pathlib import Path

LABEL = "org.macwatchkeep.log-integrity"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--interval", default=300, type=int)
    args = parser.parse_args()
    if not 60 <= args.interval <= 86400:
        parser.error("interval must be between 60 and 86400 seconds")
    os.umask(0o077)
    config = args.config.resolve(strict=True)
    state = args.state.absolute()
    folder = state.parent.resolve(strict=True)
    info = folder.stat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o077 or not state.is_file():
        parser.error("enroll a database in a private directory first")
    script = Path(__file__).resolve().with_name("log-integrity.py")
    job = {
        "Label": LABEL,
        "ProgramArguments": [sys.executable, "-I", "-B", str(script), "check",
                             "--config", str(config), "--state", str(state), "--quiet"],
        "RunAtLoad": True,
        "StartInterval": args.interval,
        "ProcessType": "Background",
        "Nice": 10,
        "Umask": 0o077,
        "HardResourceLimits": {"Core": 0},
    }
    plistlib.dump(job, sys.stdout.buffer)


if __name__ == "__main__":
    main()
