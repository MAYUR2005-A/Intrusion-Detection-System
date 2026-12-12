# Intrusion Detection System

Scores login sessions as **ALLOW**, **MONITOR** or **BLOCK** and shows them on a live admin dashboard with a sound and banner alert. Alerts notify the admin only.

## Rules

| Condition | Verdict |
|---|---|
| Failed logins > 2 | BLOCK |
| IP reputation score > 0.5997 | BLOCK |
| Browser is Unknown and login attempts > 3 | BLOCK |
| Session duration > 2500 and no block rule fires | MONITOR |
| Otherwise | ALLOW |

On the included dataset: 6063 ALLOW, 238 MONITOR, 3236 BLOCK.

## Files

- `ids.py`: loads the data, learns thresholds, scores sessions
- `server.py`: FastAPI and SQLite server
- `static/index.html`: admin dashboard
- `demo_threat.py`: sends simulated sessions to the server
- `agent.py`: worker PC agent for real logon events or demo scenarios
- `bad_ips.txt`: source IPs that score 0.9
- `tests/`: test suite

## Run (Windows PowerShell)

```powershell
pip install -r requirements.txt
$env:IDS_API_KEY = "choose-your-own-key"
python server.py
```

Open http://localhost:8000 and click **Enable Sound Alerts**.

In a second terminal, or on a second PC on the same network:

```powershell
$env:IDS_API_KEY = "choose-your-own-key"
python demo_threat.py http://ADMIN-PC-IP:8000
```

Use `localhost` in place of `ADMIN-PC-IP` on the same machine. A second PC also needs TCP port 8000 allowed in the admin PC's firewall.

## Worker PC agent

Demo scenarios (`normal`, `guessing`, `bad_ip`, `bot`, `long`, `slow`):

```powershell
$env:IDS_API_KEY = "choose-your-own-key"
python agent.py --server http://ADMIN-PC-IP:8000 --scenario guessing
```

Real logon events, in PowerShell run as Administrator:

```powershell
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Logoff" /success:enable
$env:IDS_API_KEY = "choose-your-own-key"
python agent.py --server http://ADMIN-PC-IP:8000 --live
```

The agent reads logon and logoff events only. It does not record keystrokes, screens or browsing. Tell anyone who uses a monitored PC.

## Tests

```powershell
pytest -v
```

## Limitations

- Demo script and scenario sessions are simulated.
- Live monitoring is Windows only. Windows logs give no browser or IP reputation, so those show as not available unless the source IP is in `bad_ips.txt`.
- The dashboard's read endpoints need no key, so run it only on a trusted network.
