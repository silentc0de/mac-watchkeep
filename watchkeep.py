#!/usr/bin/env python3
"""Mac Watchkeep: local security observations and optional Signal digests."""
import argparse
import base64
import collections
import datetime as dt
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import tempfile
import time

UTC = dt.timezone.utc
SAFE = re.compile(r"^[A-Za-z0-9_.+ -]{1,96}$")
CATEGORIES = {
    "sshd": ("remote_login", r"accepted|failed|invalid user|session opened|session closed"),
    "sshd-session": ("remote_login", r"accepted|failed|invalid user|session opened|session closed"),
    "screensharingd": ("screen_sharing", r"authenticat|session"),
    "sudo": ("privilege", r"command=|failure|not in sudoers|authenticat"),
    "loginwindow": ("console", r"login|logout|unlock|locked"),
    "installd": ("software_install", r"install|remove"),
    "softwareupdated": ("software_update", r"install|complete|fail"),
    "syspolicyd": ("gatekeeper", r"denied|assessment|reject"),
    "XProtectService": ("xprotect", r"malware|remediat|detect"),
    "XProtectRemediator": ("xprotect", r"malware|remediat|detect"),
    "tccd": ("privacy_control", r"grant|deny|denied|decision"),
    "santad": ("santa", r"allow|deny|block|policy|execution|sync"),
    "Santa": ("santa", r"allow|deny|block|policy|execution|sync"),
}
PREDICATE = "process IN {" + ",".join(json.dumps(x) for x in CATEGORIES) + "}"

def run(argv, timeout=12, input_text=None):
    return subprocess.run(argv, text=True, errors="replace", capture_output=True,
                          input=input_text, timeout=timeout)

def now_iso():
    return dt.datetime.now(UTC).isoformat()

def safe_name(value):
    name = Path(value).name
    return name if SAFE.fullmatch(name) else "redacted"

def atomic_json(path, value):
    fd, temp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(value, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)

def private(path, directory=False):
    info = path.lstat()
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if not expected(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise PermissionError(f"Expected private, owned path: {path}")

def append(root, events, now):
    if not events:
        return
    day = dt.datetime.fromtimestamp(now, UTC).strftime("%Y%m%d")
    target = root / f"events-{day}.jsonl"
    if target.exists() and target.stat().st_size >= 8 * 1024 * 1024:
        target.rename(root / f"events-{day}-{time.time_ns()}.jsonl")
    with target.open("a",encoding="utf-8") as stream:
        for event in events:
            stream.write(json.dumps(event,ensure_ascii=True) + "\n")

def snapshot():
    result = run(["/bin/ps","-Aco","pid=,lstart=,pcpu=,pmem=,comm="])
    if result.returncode:
        raise RuntimeError("ps failed")
    processes = {}
    for row in result.stdout.splitlines():
        parts = row.split(None,8)
        try:
            pid = int(parts[0])
            processes[pid] = {"process":safe_name(parts[8]),"started":" ".join(parts[1:6]),
                              "cpu":float(parts[6]),"memory":float(parts[7])}
        except (IndexError,ValueError):
            continue
    return processes

def sockets():
    scan = run(["/usr/sbin/lsof","-nP","-i","-FpcfPn"])
    if scan.returncode not in (0,1):
        raise RuntimeError("lsof failed")
    listening, rows, seen_pids = set(), [], set()
    pid, process, proto = None, "", ""
    for line in scan.stdout.splitlines():
        key, value = line[:1], line[1:]
        if key == "p" and value.isdigit():
            pid, process = int(value), ""
            seen_pids.add(pid)
        elif key == "c":
            process = safe_name(value)
        elif key == "f":
            proto = ""
        elif key == "P":
            proto = value
        elif key == "n" and "->" in value:
            local, remote = value.split("->",1)
            rows.append((pid,process,proto,local,remote))
        elif key == "n" and proto == "TCP":
            listening.add(value.rsplit(":",1)[-1])
    for pid,name,proto,local,remote in rows:
        address,_,port = remote.rpartition(":")
        try:
            address = ipaddress.ip_address(address.strip("[]").split("%",1)[0])
        except ValueError:
            continue
        if address.is_loopback or not port.isdigit():
            continue
        if proto == "TCP" and local.rsplit(":",1)[-1] in listening:
            continue
        yield (pid,name,proto,str(address),int(port))
    yield seen_pids

def compute_activity(state, cfg, now):
    when = dt.datetime.fromtimestamp(now,UTC).isoformat()
    first = snapshot()
    scanned = list(sockets())
    second = snapshot()
    visible = set(first) | set(second)
    prior_diff = state.get("pid_discrepancies",{})
    diff = {str(p): prior_diff.get(str(p),0)+1 for p in scanned[-1] - visible}
    events = [{"time":when,"kind":"process_view_gap","pid":int(pid),"consecutive":n}
              for pid,n in diff.items() if n == 3]
    state["pid_discrepancies"] = diff
    old = state.get("processes")
    identifiers = {str(pid):item["started"] for pid,item in second.items()}
    if old is not None:
        for pid,item in second.items():
            if old.get(str(pid)) != item["started"]:
                events.append({"time":when,"kind":"process_start_observed","pid":pid,"process":item["process"]})
    state["processes"] = identifiers
    old_sockets = set(state.get("sockets",[]))
    known = collections.deque(state.get("public_ips",[]),maxlen=4096)
    known_set = set(known)
    current = []
    for pid,name,proto,host,port in scanned[:-1]:
        key = f"{pid}|{proto}|{host}|{port}"
        current.append(key)
        if key in old_sockets:
            continue
        first_public = ipaddress.ip_address(host).is_global and host not in known_set
        if first_public:
            if len(known) == known.maxlen:
                known_set.discard(known[0])
            known.append(host)
            known_set.add(host)
        events.append({"time":when,"kind":"outbound_socket_observed","pid":pid,
                       "process":name,"protocol":proto,"address":host,"port":port,
                       "first_observed_public_ip":first_public})
    state["sockets"], state["public_ips"] = current, list(known)
    pressure = run(["/usr/bin/memory_pressure","-Q"])
    free = re.search(r"free percentage:\s*(\d+)%",pressure.stdout,re.I)
    free = int(free[1]) if free else None
    hot = [{"pid":pid,"process":row["process"],"cpu_pct":row["cpu"],"memory_pct":row["memory"]}
           for pid,row in second.items() if row["cpu"] >= cfg["cpu_threshold"] or row["memory"] >= cfg["memory_threshold"]]
    if (hot or free is not None and free<=cfg["memory_free_threshold"]) and now-state.get("last_pressure",0)>=900:
        state["last_pressure"]=now
        events.append({"time":when,"kind":"resource_threshold","processes":hot[:20],"memory_free_pct":free})
    return events

def integrity(cfg):
    values = {}
    for label,name in cfg["watched_paths"].items():
        p = Path(name)
        candidates = sorted(p.iterdir()) if p.is_dir() and not p.is_symlink() else [p]
        for child in candidates[:1500]:
            key = label + "/" + safe_name(child.name)
            try:
                descriptor = os.open(child, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(descriptor,"rb") as stream:
                    info = os.fstat(stream.fileno())
                    if stat.S_ISREG(info.st_mode) and info.st_size <= 2*1024*1024:
                        values[key] = hashlib.sha256(stream.read(2*1024*1024+1)).hexdigest()
            except OSError:
                continue
    rules = run(["/sbin/pfctl","-sr"])
    status = run(["/sbin/pfctl","-si"])
    if rules.returncode == status.returncode == 0:
        summary = "\n".join(row.split("Debug:",1)[0].strip() for row in status.stdout.splitlines() if row.startswith("Status:"))
        summary = re.sub(r" for .*","",summary)
        values["active_pf"] = hashlib.sha256((summary+rules.stdout).encode()).hexdigest()
    firewall=run(["/usr/libexec/ApplicationFirewall/socketfilterfw","--getglobalstate"])
    if firewall.returncode == 0:
        values["application_firewall"] = "enabled" if "State = 1" in firewall.stdout else "disabled"
    extensions=run(["/usr/bin/systemextensionsctl","list"])
    santa=next((row for row in extensions.stdout.splitlines() if "santa.daemon" in row.lower()),"")
    values["santa_extension"] = santa.rpartition("[")[-1].rstrip("]") if santa else "not observed"
    return values

def native_audit(state, now):
    result = run(["/usr/bin/log","show","--last","75s","--style","ndjson",
                  "--info","--predicate",PREDICATE],timeout=20)
    if result.returncode:
        raise RuntimeError("Unified Log query failed")
    keep = {sig:stamp for sig,stamp in state.get("unified_seen",{}).items() if now-stamp<=180}
    out=[]
    for line in result.stdout.splitlines():
        try:
            row=json.loads(line)
            name=Path(row.get("processImagePath") or "").name
            if name not in CATEGORIES: continue
            message=row.get("eventMessage","")
            category,pattern=CATEGORIES[name]
            if not re.search(pattern,message,re.I): continue
        except (ValueError,TypeError):
            continue
        signature=hashlib.sha256(line.encode()).hexdigest()
        if signature in keep: continue
        keep[signature]=now
        entry={"time":row.get("timestamp") or now_iso(),"kind":category,"process":name}
        entry["result"]="failure_or_block" if re.search(r"\b(failed|denied|rejected|block|blocked|failure)\b",message,re.I) else "observed"
        if category in ("remote_login","screen_sharing"):
            match=re.search(r"(?:\bfrom |Viewer Address:\s*)([A-Fa-f0-9:.]+)",message,re.I)
            if match:
                try: entry["source_ip"]=str(ipaddress.ip_address(match[1]))
                except ValueError: pass
        out.append(entry)
    state["unified_seen"]=dict(list(keep.items())[-5000:])
    return out

REPORT_BYTES = 2 * 1024 * 1024
REPORT_FILES = 128


def report_payload(root, first, last):
    oldest = dt.datetime.fromtimestamp(first, UTC).date()
    day = dt.datetime.fromtimestamp(last, UTC).date()
    parts = []
    remaining = REPORT_BYTES
    file_budget = REPORT_FILES
    while day >= oldest and remaining and file_budget:
        date = day.strftime("%Y%m%d")
        active = root / f"events-{date}.jsonl"
        rotated = sorted(root.glob(f"events-{date}-*.jsonl"), reverse=True)
        for path in [active, *rotated]:
            try:
                private(path)
                with path.open("rb") as stream:
                    size = stream.seek(0, os.SEEK_END)
                    start = max(size - remaining, 0)
                    stream.seek(start)
                    block = stream.read(min(size, remaining))
            except FileNotFoundError:
                continue
            file_budget -= 1
            remaining -= len(block)
            if start:
                _, _, block = block.partition(b"\n")
            if block:
                parts.append(base64.b64encode(block).decode("ascii"))
            if not remaining or not file_budget:
                break
        day -= dt.timedelta(days=1)
    return {"title": "Mac Watchkeep security digest", "chunks": parts[::-1],
            "start": first, "end": last, "limit_reached": not remaining or not file_budget}

SANDBOX = ('(version 1)(allow default)(deny network*)(deny file-write*)'
           '(deny process-fork)(deny file-read* (subpath "/Users") (subpath "/Volumes") '
           '(subpath "/private/var/db") (subpath "/private/var/log"))')


def safe_digest(report_input):
    guard = Path(__file__).with_name("reportguard.py")
    private(guard)
    payload = json.dumps(report_input, ensure_ascii=True)
    with tempfile.TemporaryDirectory(prefix="watchkeep-sanitizer-") as tmp:
        os.chmod(tmp,0o755)
        result=subprocess.run(
            ["/usr/bin/sudo","-n","-u","nobody","/usr/bin/sandbox-exec","-p",SANDBOX,
             "/usr/bin/python3","-I","-S","-B","-c",guard.read_text(encoding="utf-8")],
            input=payload,text=True,capture_output=True,timeout=20,cwd=tmp)
    if result.returncode:
        raise RuntimeError("Report sanitizer failed; no report was transmitted.")
    output=json.loads(result.stdout)
    return output["text"],output["rows"]


def signal_send(cfg, report, text):
    target=cfg["signal"]
    uid=int(run(["/usr/bin/id","-u",target["run_as"]]).stdout)
    gid=int(run(["/usr/bin/id","-g",target["run_as"]]).stdout)
    if uid == 0:
        raise ValueError("Signal sender must be unprivileged")
    with tempfile.TemporaryDirectory(prefix="mac-watchkeep-") as directory:
        temp=Path(directory)/report.name
        temp.write_bytes(report.read_bytes())
        temp.chmod(0o600)
        os.chown(temp,uid,gid)
        os.chown(directory,uid,gid)
        cmd=["/usr/bin/sudo","-n","-u",target["run_as"],target["binary"],"--config",
             target["profile"],"-a",target["account"],"send","--username",
             target["recipient"],"--attachment",str(temp),"--message",text]
        return run(cmd,timeout=50).returncode == 0

def retention(root, days, now):
    files=[p for pattern in ("events-*.jsonl","report-*.jsonl") for p in root.glob(pattern)]
    remaining=256*1024*1024
    for p in sorted(files,key=lambda f:f.stat().st_mtime,reverse=True):
        info=p.stat()
        remaining-=info.st_size
        if now-info.st_mtime>days*86400 or remaining<0:
            p.unlink()

def execute(cfg, root, test=False):
    state_path=root/"state.json"
    if state_path.exists():
        private(state_path)
    now=time.time()
    state=json.loads(state_path.read_text()) if state_path.exists() else {"last_report":now}
    if test:
        if not cfg.get("signal"):
            raise SystemExit("Signal is not configured.")
        test_report=root/"test-report.jsonl"
        message, rows = safe_digest({
            "title": "Mac Watchkeep synthetic test",
            "rows": [{"kind": "watchkeep_delivery_test"}],
        })
        with test_report.open("w", encoding="utf-8") as stream:
            for row in rows:
                stream.write(json.dumps(row, ensure_ascii=True) + "\n")
        if not signal_send(cfg, test_report, message):
            raise SystemExit("Signal did not confirm test submission.")
        print("Signal accepted the synthetic attachment.")
        return
    events=[]
    for check in (compute_activity,native_audit):
        try:
            events.extend(check(state,cfg,now) if check is compute_activity else check(state,now))
        except (OSError,RuntimeError,subprocess.TimeoutExpired):
            events.append({"time":now_iso(),"kind":"collector_unavailable","collector":check.__name__})
    try:
        baseline=integrity(cfg)
        if "integrity" in state:
            old=state["integrity"]
            changed=sorted(k for k in set(baseline)|set(old) if baseline.get(k)!=old.get(k))
            if changed:
                events.append({"time":now_iso(),"kind":"security_state_change","changed":changed[:80]})
        state["integrity"]=baseline
    except (OSError,subprocess.TimeoutExpired):
        events.append({"time":now_iso(),"kind":"collector_unavailable","collector":"integrity"})
    append(root,events,now)
    if now-state["last_report"]>=cfg["report_hours"]*3600:
        report=root/f"report-{time.time_ns()}.jsonl"
        try:
            message,rows=safe_digest(report_payload(root, state["last_report"], now))
        except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired):
            append(root,[{"time":now_iso(),"kind":"isolated_report_failed"}],now)
            atomic_json(state_path,state)
            return
        with report.open("x",encoding="utf-8") as stream:
            header={"kind":"report_header","window_start":state["last_report"],"window_end":now,
                    "selected_event_limit":3000,"santa_extension":state.get("integrity",{}).get("santa_extension")}
            for row in [header]+rows:
                stream.write(json.dumps(row,ensure_ascii=True)+"\n")
        state.update(last_report=now,last_delivery="attempted" if cfg.get("signal") else "local_only")
        atomic_json(state_path,state)
        if cfg.get("signal"):
            try:
                ok=signal_send(cfg,report,message)
            except (OSError,ValueError,subprocess.TimeoutExpired):
                ok=False
            state["last_delivery"]="accepted" if ok else "unconfirmed"
    atomic_json(state_path,state)
    retention(root,cfg["retention_days"],now)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config",type=Path,required=True)
    parser.add_argument("--test-signal",action="store_true")
    args=parser.parse_args()
    os.umask(0o077)
    signal.signal(signal.SIGTERM, lambda *_: sys_exit())
    private(args.config)
    cfg=json.loads(args.config.read_text())
    root=Path(cfg["state_directory"])
    private(root,directory=True)
    with (root/".lock").open("a") as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            return
        execute(cfg,root,args.test_signal)

def sys_exit():
    raise SystemExit(0)

if __name__=="__main__":
    main()
