# Intrusion Detection System

<<<<<<< HEAD
## Run (needs Python 3.10 or newer)
Open a terminal in this folder:

    python -m pip install -r requirements.txt
    python -m uvicorn server:app

Open http://127.0.0.1:8000

## Offline mode
Upload a CSV from `samples/`:
1. `1_unseen_with_answers.csv`: 30% of the data the model never trained on. Shows precision, recall and accuracy.
2. `2_unseen_without_answers.csv`: the same rows with the answer column removed. Flags must be identical.
3. `3_demo_cases.csv`: hand-written cases. Expected: normal and slow attacker PASSED, bad data CHECK, the rest FLAGGED.

Automated checks: `python -m pytest`

## Online mode, on one PC
Keep the server running, open a second terminal and run `python send_session.py`. Watch "Live monitor".

## Online mode, two PCs on the same Wi-Fi (not yet tried on real hardware)
Admin PC (PowerShell):

    $env:IDS_API_KEY = "choose-a-secret"
    python -m uvicorn server:app --host 0.0.0.0

Host PC: `python send_session.py http://ADMIN-IP:8000 choose-a-secret`

The dashboard stays on the admin PC. Traffic is plain HTTP, so use it only on a trusted network.
The sessions sent are simulated; reading real login logs from the host PC is the next step.
=======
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
>>>>>>> f4c74b44a464b242860bed44ebaab9dae4f564d6
