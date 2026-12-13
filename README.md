# Intrusion Detection System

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
