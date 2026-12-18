#!/usr/bin/env python3
"""Configure Mac Watchkeep and install its launchd job."""
import getpass
import os
from pathlib import Path
import plistlib
import pwd
import re
import shutil
import subprocess
import sys

import watchkeep

LABEL = "org.macwatchkeep.observer"
INSTALL = Path("/Library/Application Support/Mac Watchkeep")
PLIST = Path("/Library/LaunchDaemons") / (LABEL + ".plist")


def ask(label, default="", validate=lambda value: bool(value)):
    while True:
        suffix = f" [{default}]" if default else ""
        answer = input(f"{label}{suffix}: ").strip() or default
        if validate(answer):
            return answer
        print("That value is not valid. Try again.")


def integer(label, default, low, high):
    return int(ask(label, str(default), lambda x: x.isdigit() and low <= int(x) <= high))


def absolute(label, default="", exists=False):
    return ask(label, default, lambda x: Path(x).is_absolute() and (not exists or Path(x).exists()))


def yes(label, default="n"):
    return ask(label+" (y/n)", default, lambda x:x.lower() in ("y","n")).lower()=="y"


def local_account(name):
    try:
        return pwd.getpwnam(name).pw_uid >= 1
    except KeyError:
        return False


def collect():
    seconds=integer("Sample interval in seconds",60,30,70)
    options={"state_directory":str(INSTALL/"state"),"report_hours":integer("Digest interval in hours",12,1,24),
             "retention_days":integer("Local retention in days",90,1,365),
             "cpu_threshold":integer("CPU alert threshold per process (100 = one core)",90,10,6400),
             "memory_threshold":integer("RAM percent per process for an alert",20,1,100),
             "memory_free_threshold":integer("System free-memory threshold (percent)",10,1,50),
             "watched_paths": {
                 "ssh":"/etc/ssh/sshd_config","ssh_dropins":"/etc/ssh/sshd_config.d",
                 "firewall":"/etc/pf.conf","firewall_anchors":"/etc/pf.anchors",
                 "launch_daemons":"/Library/LaunchDaemons","launch_agents":"/Library/LaunchAgents",
             }, "signal":None}
    while yes("Watch an additional configuration file or directory"):
        label=ask("Non-identifying label",validate=lambda x: bool(re.fullmatch(r"[a-zA-Z0-9_-]{1,32}",x)) and x not in options["watched_paths"])
        options["watched_paths"][label]=absolute("Absolute path",exists=True)
    if yes("Enable Signal delivery from an existing signal-cli account"):
        user=ask("Existing unprivileged local account that owns the Signal profile",
                 os.environ.get("SUDO_USER") or getpass.getuser(),local_account)
        binary=absolute("Absolute path to signal-cli",shutil.which("signal-cli") or "",True)
        home=Path(pwd.getpwnam(user).pw_dir)
        profile=absolute("Absolute path to its existing Signal profile",str(home/".local/share/signal-cli"),True)
        account=ask("Registered Signal sender in international form",validate=lambda x:bool(re.fullmatch(r"\+[1-9][0-9]{6,14}",x)))
        username=ask("Recipient’s full Signal username",validate=lambda x:bool(re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]{1,30}\.[0-9]{2,10}",x)))
        options["signal"]={"run_as":user,"binary":binary,"profile":profile,"account":account,"recipient":username}
    return options,seconds


def install(config, interval):
    interpreter=Path(sys.executable).resolve()
    if any(path.stat().st_uid != 0 or path.stat().st_mode & 0o022
           for path in (interpreter, *interpreter.parents)):
        raise SystemExit("Use a root-owned Python in directories writable only by root.")
    INSTALL.mkdir(mode=0o700)
    (INSTALL/"state").mkdir(mode=0o700)
    code=INSTALL/"watchkeep.py"
    config_file=INSTALL/"config.json"
    guard=INSTALL/"reportguard.py"
    shutil.copyfile(Path(__file__).with_name("watchkeep.py"),code)
    code.chmod(0o600)
    shutil.copyfile(Path(__file__).with_name("reportguard.py"),guard)
    guard.chmod(0o600)
    watchkeep.atomic_json(config_file,config)
    args=[str(interpreter),"-I","-B",str(code),"--config",str(config_file)]
    job={"Label":LABEL,"ProgramArguments":args,"WorkingDirectory":str(INSTALL),
         "RunAtLoad":True,"StartInterval":interval,"ProcessType":"Background",
         "Nice":10,"Umask":0o077,"HardResourceLimits":{"Core":0}}
    with PLIST.open("xb") as handle:
        plistlib.dump(job,handle)
    PLIST.chmod(0o644)
    subprocess.run(["/usr/bin/plutil","-lint",str(PLIST)],check=True)
    subprocess.run(["/bin/launchctl","bootstrap","system",str(PLIST)],check=True)
    print(f"Installed and started {LABEL}. Configuration and reports are under {INSTALL}.")
    if config["signal"]:
        import shlex
        command=" ".join(shlex.quote(arg) for arg in ["sudo",*args,"--test-signal"])
        print(f"To send one synthetic test message and attachment, run:\n  {command}")


def main():
    if sys.platform!="darwin" or os.geteuid()!=0:
        raise SystemExit("Run on macOS using sudo and a root-owned Python 3.9+ interpreter.")
    if INSTALL.exists() or INSTALL.is_symlink() or PLIST.exists() or PLIST.is_symlink():
        raise SystemExit("An installation already exists. Preserve its configuration and state before reinstalling.")
    if not Path("/usr/bin/sandbox-exec").is_file() or not Path("/usr/bin/python3").is_file():
        raise SystemExit("The report sanitizer requires macOS sandbox-exec and /usr/bin/python3.")
    os.umask(0o077)
    print("Mac Watchkeep setup")
    print("Personal settings stay in a private configuration file outside this repository.")
    install(*collect())


if __name__=="__main__":
    main()
