#!/usr/bin/env python3
"""Sanitize structured events and render the Signal digest. Input is data only."""
import base64
import collections
import datetime as dt
import ipaddress
import json
import re
import sys

MAX_INPUT=4*1024*1024
MAX_ROWS=3000
LABEL=re.compile(r"[A-Za-z0-9 _.-]{1,96}\Z")
UNSAFE=re.compile(r"(?:[\x00-\x1f\x7f-\x9f]|\$\(|\x60|<\s*/?\s*script\b|"
                  r"\b(?:curl|wget|osascript|powershell)\s+\S|(?:\||&&|;)\s*(?:bash|sh|zsh|python3?)\b|"
                  r"\b(?:javascript|data):|(?:^|\s)/(?:bin|usr/bin)/(?:sh|bash|zsh)\b)",re.I)
TEXT_FIELDS={"event","kind","source","category","process","outcome","result","protocol","severity","tool"}
NUMBERS={"pid","uid","parent","port","observations","consecutive","memory_free_pct","memory_free_percent","cpu_pct","memory_pct"}
ADDRESS_FIELDS={"address","source_ip","source_address","remote","local"}

def label(value):
    return value if isinstance(value,str) and LABEL.fullmatch(value) else None

def address(value):
    if not isinstance(value,str) or len(value)>100:
        return None
    value=value.split("%",1)[0] if ":" not in value.rpartition("%")[2] and "%" in value else value
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    host,sep,port=value.rpartition(":")
    try:
        number=int(port)
        if sep and 0<number<=65535:
            ip=ipaddress.ip_address(host.strip("[]").split("%",1)[0])
            return f"[{ip}]:{number}" if ip.version==6 else f"{ip}:{number}"
    except ValueError:
        pass
    return None

def suspicious(data, depth=0):
    if depth>5:
        return True
    if isinstance(data,str):
        return len(data)>2048 or bool(UNSAFE.search(data))
    if isinstance(data,dict):
        return len(data)>50 or any(suspicious(k,depth+1) or suspicious(v,depth+1) for k,v in data.items())
    if isinstance(data,(list,tuple)):
        return len(data)>100 or any(suspicious(v,depth+1) for v in data)
    return False

def sanitize(row):
    if not isinstance(row,dict) or suspicious(row):
        return None
    clean={}
    for key,value in row.items():
        if key in TEXT_FIELDS:
            item=label(value)
            if item is not None: clean[key]=item
        elif key in ADDRESS_FIELDS:
            item=address(value)
            if item is not None: clean[key]=item
        elif key in NUMBERS and type(value) in (int,float) and 0<=value<2**32:
            clean[key]=value
        elif key in ("first_observed_public_ip",) and isinstance(value,bool):
            clean[key]=value
        elif key=="time" and isinstance(value,str) and len(value)<=48:
            try:
                when=dt.datetime.fromisoformat(value.replace("Z","+00:00"))
                if when.tzinfo is not None: clean["time"]=when.isoformat()
            except ValueError: pass
        elif key in ("changed","paths") and isinstance(value,list):
            clean["changed_items"]=len(value)
        elif key=="processes" and isinstance(value,list):
            safe=[]
            for entry in value[:20]:
                if isinstance(entry,dict):
                    record=sanitize(entry)
                    if record: safe.append(record)
                elif isinstance(entry,(list,tuple)) and len(entry)>=4:
                    record=sanitize(dict(zip(("pid","process","cpu_pct","memory_pct"),entry)))
                    if record: safe.append(record)
            clean[key]=safe
    return clean or None

def report_records(payload):
    if "chunks" not in payload:
        return payload["rows"], 0
    rows = collections.deque(maxlen=MAX_ROWS)
    malformed = 0
    for chunk in payload["chunks"]:
        for line in base64.b64decode(chunk, validate=True).split(b"\n"):
            if not line:
                continue
            if len(line) > 16 * 1024:
                malformed += 1
                continue
            try:
                row = json.loads(line)
                value = row["time"]
                stamp = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
                if stamp.tzinfo is None:
                    raise ValueError("timezone required")
                if payload["start"] < stamp.timestamp() <= payload["end"]:
                    rows.append(row)
            except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
                malformed += 1
    return list(rows), malformed


def render(payload):
    if not isinstance(payload,dict) or not isinstance(payload.get("chunks", payload.get("rows")),list):
        raise ValueError("Expected a structured report.")
    rows, held = report_records(payload)
    clean = []
    rows = rows[-MAX_ROWS:]
    for row in rows:
        safe=sanitize(row)
        if safe is None: held+=1
        else: clean.append(safe)
    counts=collections.Counter(row.get("kind",row.get("event",row.get("category","observation"))) for row in clean)
    title=label(payload.get("title")) or "Mac security digest"
    text=[f"{title} — {len(clean)} records included, {held} held back."]
    for key,count in counts.most_common(8): text.append(f"{key.replace('_',' ')}: {count}")
    focus=("failure","deny","denied","resource","configuration","discrepancy","remote_login","ssh","process_view_gap")
    latest=[row for row in clean if row.get("first_observed_public_ip") or any(word in " ".join(str(row.get(key,"")).lower() for key in ("kind","category","event","result","outcome")) for word in focus)]
    for row in latest[-5:]:
        kind=row.get("kind",row.get("category",row.get("event","observation"))).replace("_"," ")
        value=row.get("source_ip") or row.get("source_address") or row.get("remote") or row.get("address") or row.get("process","")
        text.append(f"- {kind}"+(f": {value}" if value else ""))
    if payload.get("limit_reached"):
        text.append("Input cap reached. Earlier records may be omitted.")
    text.append("Sanitized JSON Lines attached. Full source logs stay local.")
    header={"kind":"digest_header","included":len(clean),"held_back":held}
    return {"text":"\n".join(text)[:1900],"rows":[header]+clean}

def main():
    data=sys.stdin.buffer.read(MAX_INPUT+1)
    if len(data)>MAX_INPUT:
        sys.exit("Digest input exceeds the size limit.")
    try:
        report=render(json.loads(data))
        print(json.dumps(report,ensure_ascii=True,allow_nan=False))
    except (ValueError,TypeError,RecursionError):
        sys.exit("Digest input rejected.")

if __name__=="__main__":
    main()
