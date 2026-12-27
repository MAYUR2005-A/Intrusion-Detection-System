"""Worker PC agent. Reports Windows logon/logoff events (or demo scenarios) to the IDS server.

It collects logon events only: no keystrokes, screens or browsing. Standard library only.
"""
import argparse
import json
import os
import platform
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
SUCCESS_LOGON_TYPES = {"2", "7", "10", "11"}
IGNORED_USERS = {"", "-", "system", "local service", "network service", "anonymous logon"}
IDLE_TIMEOUT = timedelta(minutes=5)
BAD_IP_SCORE = 0.9
POLL_SECONDS = 2

# name: (failed_logins, login_attempts, ip_score, browser, duration_seconds)
SCENARIOS = {
    "normal": (0, 1, 0.20, "Chrome", 600),
    "guessing": (4, 5, 0.30, "Chrome", 600),
    "bad_ip": (0, 1, 0.85, "Firefox", 600),
    "bot": (0, 5, 0.20, "Unknown", 600),
    "long": (0, 1, 0.20, "Edge", 3000),
    "slow": (2, 3, 0.20, "Chrome", 600),
}


def parse_time(text):
    """Parse Windows SystemTime, which has more than six fraction digits."""
    base, _, fraction = text.rstrip("Z").partition(".")
    micro = int((fraction + "000000")[:6])
    return datetime.fromisoformat(base).replace(microsecond=micro, tzinfo=timezone.utc)


def parse_events(xml_text):
    """Turn `wevtutil /f:xml` output (Event elements with no root) into dicts."""
    xml_text = xml_text.lstrip("﻿").strip()
    if not xml_text:
        return []
    events = []
    for node in ET.fromstring(f"<Events>{xml_text}</Events>").iter(f"{NS}Event"):
        system = node.find(f"{NS}System")
        data = {d.get("Name"): (d.text or "") for d in node.iter(f"{NS}Data")}
        events.append({
            "event_id": int(system.findtext(f"{NS}EventID")),
            "record_id": int(system.findtext(f"{NS}EventRecordID")),
            "time": parse_time(system.find(f"{NS}TimeCreated").get("SystemTime")),
            "user": data.get("TargetUserName", ""),
            "logon_type": data.get("LogonType", ""),
            "logon_id": data.get("TargetLogonId", ""),
            "linked_id": data.get("TargetLinkedLogonId", ""),
            "source_ip": data.get("IpAddress", "") or "-",
        })
    return sorted(events, key=lambda e: e["record_id"])


def is_real_user(name):
    lower = name.strip().lower()
    return not (lower in IGNORED_USERS or lower.endswith("$")
                or lower.startswith(("dwm-", "umfd-")))


def load_bad_ips(path):
    try:
        lines = Path(path).read_text(encoding="utf-8-sig").splitlines()
    except FileNotFoundError:
        return set()
    return {line.split("#")[0].strip() for line in lines} - {""}


class SessionTracker:
    """Keeps one active session per user and turns events into server payloads."""

    def __init__(self, pc_name, bad_ips=()):
        self.pc_name = pc_name
        self.bad_ips = set(bad_ips)
        self.sessions = {}

    def handle(self, event):
        """Return (session, event_info), or None if the event is ignored."""
        user = event["user"].strip()
        if not is_real_user(user):
            return None
        key = user.lower()
        session = self.sessions.get(key)
        if session and event["time"] - session["last"] > IDLE_TIMEOUT:
            del self.sessions[key]
            session = None

        event_id = event["event_id"]
        if event_id == 4625:
            kind, result = "failed_logon", "failure"
        elif event_id == 4624:
            if event["logon_type"] not in SUCCESS_LOGON_TYPES:
                return None
            # Windows can log one sign-in twice, as two linked logon IDs.
            ids = {event["logon_id"], event["linked_id"]} - {"", "0x0"}
            if session and ids & session["seen_ids"]:
                session["seen_ids"] |= ids
                return None
            kind, result = "logon", "success"
        elif event_id in (4634, 4647):
            # An unlock (type 7) logs off its temporary logon at once; that is not a sign-out.
            if not session or event["logon_id"] not in session["open_ids"]:
                return None
            kind, result = "logoff", "success"
        else:
            return None

        if session is None:
            session = {
                "id": f"LIVE-{self.pc_name}-{uuid.uuid4().hex[:8]}",
                "start": event["time"], "last": event["time"],
                "failed": 0, "attempts": 0, "ip_score": 0.0,
                "seen_ids": set(), "open_ids": set(),
            }
            self.sessions[key] = session

        session["last"] = event["time"]
        if kind != "logoff":
            session["attempts"] += 1
        if kind == "failed_logon":
            session["failed"] += 1
        if kind == "logon":
            ids = {event["logon_id"], event["linked_id"]} - {"", "0x0"}
            session["seen_ids"] |= ids
            if event["logon_type"] != "7":
                session["open_ids"] |= ids
        if event["source_ip"] in self.bad_ips:
            session["ip_score"] = BAD_IP_SCORE
        if kind == "logoff":
            del self.sessions[key]

        payload = {
            "session_id": session["id"],
            "pc_name": self.pc_name,
            "browser_type": "NotApplicable",
            "failed_logins": session["failed"],
            "login_attempts": session["attempts"],
            "ip_reputation_score": session["ip_score"],
            "session_duration": max(0.0, (event["time"] - session["start"]).total_seconds()),
            "source": "live",
        }
        info = {
            "timestamp": event["time"].isoformat(),
            "user": user,
            "event_type": kind,
            "result": result,
            "source_ip": event["source_ip"],
        }
        return payload, info


def find_event_field(schema):
    """From the server's OpenAPI schema, find where the live event belongs.

    Returns the field name, or None if the server takes the event fields at the top level.
    """
    try:
        components = schema["components"]["schemas"]
        body = schema["paths"]["/api/sessions"]["post"]["requestBody"]
        ref = body["content"]["application/json"]["schema"]["$ref"]
        properties = components[ref.split("/")[-1]]["properties"]
    except (KeyError, TypeError):
        return "event"
    if "event_type" in properties:
        return None
    for name, spec in properties.items():
        for option in [spec, *spec.get("anyOf", [])]:
            target = components.get(option.get("$ref", "").split("/")[-1], {})
            if "event_type" in target.get("properties", {}):
                return name
    return "event"


def build_body(payload, info, event_field):
    if event_field is None:
        return {**payload, **info}
    return {**payload, event_field: info}


def post(server, api_key, body):
    request = urllib.request.Request(
        f"{server}/api/sessions", data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "X-API-Key": api_key})
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.load(response)


def read_security_log(since):
    stamp = since.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    query = ("*[System[(EventID=4624 or EventID=4625 or EventID=4634 or EventID=4647)"
             f" and TimeCreated[@SystemTime>='{stamp}']]]")
    done = subprocess.run(["wevtutil", "qe", "Security", f"/q:{query}", "/f:xml"],
                          capture_output=True)
    if done.returncode != 0:
        message = done.stderr.decode(errors="replace").strip()
        sys.exit(f"Cannot read the Security log: {message}\n"
                 "Run PowerShell as Administrator and try again.")
    return done.stdout.decode("utf-8", errors="replace")


def run_live(server, api_key, pc_name, bad_ips_path):
    try:
        with urllib.request.urlopen(f"{server}/openapi.json", timeout=10) as response:
            event_field = find_event_field(json.load(response))
    except (urllib.error.URLError, OSError, ValueError) as error:
        sys.exit(f"Cannot reach the server at {server}: {error}")

    tracker = SessionTracker(pc_name, load_bad_ips(bad_ips_path))
    since, last_record, pending = datetime.now(timezone.utc), 0, []
    print(f"Monitoring logon events on {pc_name}. Press Ctrl+C to stop.")
    while True:
        for event in parse_events(read_security_log(since)):
            if event["record_id"] <= last_record:
                continue
            last_record, since = event["record_id"], event["time"]
            handled = tracker.handle(event)
            if handled:
                pending.append(build_body(*handled, event_field))
        while pending:
            try:
                reply = post(server, api_key, pending[0])
                print(f"{pending[0]['session_id']}: {reply.get('verdict')} {reply.get('reasons')}")
            except urllib.error.HTTPError as error:
                print(f"Server rejected the event ({error.code}): {error.read().decode(errors='replace')}")
            except (urllib.error.URLError, OSError) as error:
                print(f"Server unreachable, will retry: {error}")
                break
            pending.pop(0)
        time.sleep(POLL_SECONDS)


def run_scenario(server, api_key, pc_name, name):
    failed, attempts, ip_score, browser, duration = SCENARIOS[name]
    reply = post(server, api_key, {
        "session_id": f"SIM-{name}-{uuid.uuid4().hex[:8]}", "pc_name": pc_name,
        "browser_type": browser, "failed_logins": failed, "login_attempts": attempts,
        "ip_reputation_score": ip_score, "session_duration": duration, "source": "simulated"})
    print(f"{name}: {reply.get('verdict')} {reply.get('reasons')}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True, help="for example http://192.168.1.25:8000")
    parser.add_argument("--api-key", default=os.environ.get("IDS_API_KEY"))
    parser.add_argument("--bad-ips", default=str(Path(__file__).with_name("bad_ips.txt")))
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--live", action="store_true")
    mode.add_argument("--scenario", choices=SCENARIOS)
    args = parser.parse_args()
    if not args.api_key:
        sys.exit("Set IDS_API_KEY or pass --api-key.")
    server = args.server.rstrip("/")
    try:
        if args.live:
            run_live(server, args.api_key, platform.node(), args.bad_ips)
        else:
            run_scenario(server, args.api_key, platform.node(), args.scenario)
    except KeyboardInterrupt:
        print("Stopped.")
    except (urllib.error.URLError, OSError) as error:
        sys.exit(f"Request failed: {error}")


if __name__ == "__main__":
    main()
