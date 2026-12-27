"""Simulates a host PC sending sessions (online mode).
Same PC:      python send_session.py
Another PC:   python send_session.py http://ADMIN-IP:8000 SHARED-KEY
"""
import json
import socket
import sys
import time
import urllib.request

url = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000") + "/api/sessions"
key = sys.argv[2] if len(sys.argv) > 2 else ""
base = dict(pc_name=socket.gethostname(), network_packet_size=500, protocol_type="TCP",
            login_attempts=2, session_duration=600, encryption_used="AES",
            ip_reputation_score=0.2, failed_logins=0, browser_type="Chrome", unusual_time_access=0)
for name, change in [("normal", {}),
                     ("password-guessing", dict(failed_logins=5, login_attempts=9)),
                     ("risky-ip", dict(ip_reputation_score=0.85))]:
    body = json.dumps({**base, **change, "session_id": "SIM-" + name}).encode()
    req = urllib.request.Request(url, body, {"Content-Type": "application/json", "X-API-Key": key})
    with urllib.request.urlopen(req, timeout=10) as r:
        print(name, "->", json.load(r))
    time.sleep(2)
