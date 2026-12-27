
import csv
import io
import os
import secrets
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, Field

from model import LABEL, Detector

ROOT = Path(__file__).parent
DB = Path(os.environ.get("IDS_DB", ROOT / "ids.db"))
MAX_BYTES = 5 * 1024 * 1024

detector = Detector()
app = FastAPI(title="Intrusion Detection System")


# Database connection
def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row

    con.execute("""
        CREATE TABLE IF NOT EXISTS results(
            id INTEGER PRIMARY KEY,
            batch TEXT,
            source TEXT,
            time TEXT,
            session_id TEXT,
            pc_name TEXT,
            verdict TEXT,
            reason TEXT
        )
    """)

    return con


# Save results
def save(rows):
    with closing(db()) as con, con:
        con.executemany(
            "INSERT INTO results(batch,source,time,session_id,pc_name,verdict,reason) "
            "VALUES(?,?,?,?,?,?,?)",
            rows
        )


# API key authentication for external PCs
def guard(request: Request):
    key = os.environ.get("IDS_API_KEY", "")
    given = request.headers.get("x-api-key", "")

    if not key or not secrets.compare_digest(
        given.encode(), key.encode()
    ):
        raise HTTPException(401, "API key required")


# Dashboard
@app.get("/")
def home():
    return FileResponse(ROOT / "static" / "index.html")


# Model information for dashboard
@app.get("/api/model")
def model_info():
    return {
        "depth": detector.depth,
        "rules": detector.rules(),
        "plain_rules": detector.plain_rules(),
        "test": detector.test_metrics
    }


# Offline CSV upload
@app.post("/api/upload")
def upload(file: UploadFile):
    data = file.file.read(MAX_BYTES + 1)

    if len(data) > MAX_BYTES:
        raise HTTPException(413, "File is larger than 5 MB")

    try:
        from model import read_csv

        df = read_csv(io.BytesIO(data))

        if df.empty:
            raise ValueError("The file has no rows")

        scored = detector.score(df)

    except (ValueError, UnicodeDecodeError) as e:
        raise HTTPException(422, str(e))

    batch = uuid.uuid4().hex
    now = datetime.now().isoformat(timespec="seconds")

    ids = (
        df["session_id"].tolist()
        if "session_id" in df
        else [f"row {i + 1}" for i in range(len(df))]
    )

    save([
        (batch, "offline", now, s, "", v, r)
        for s, (v, r) in zip(ids, scored)
    ])

    metrics = None

    if LABEL in df:
        keep = [
            i for i, (truth, (v, _)) in enumerate(zip(df[LABEL], scored))
            if truth in ("0", "1") and v != "CHECK"
        ]

        if keep:
            metrics = detector.metrics(
                [int(df[LABEL].iloc[i]) for i in keep],
                [int(scored[i][0] == "FLAGGED") for i in keep]
            )

    verdicts = [v for v, _ in scored]

    order = {
        "FLAGGED": 0,
        "CHECK": 1,
        "PASSED": 2
    }

    rows = sorted(
        (
            {"session_id": s, "verdict": v, "reason": r}
            for s, (v, r) in zip(ids, scored)
        ),
        key=lambda x: order[x["verdict"]]
    )

    triggers = {
        "failed logins": "Failed logins",
        "login attempts": "Login attempts",
        "IP risk score": "Risky IP address",
        "browser type": "Unknown browser"
    }

    why = {
        label: sum(
            v == "FLAGGED" and key in r
            for v, r in scored
        )
        for key, label in triggers.items()
    }

    return {
        "batch": batch,
        "total": len(df),
        "why": why,
        "counts": {
            k: verdicts.count(k)
            for k in order
        },
        "seen_in_training": sum(
            s in detector.train_ids for s in ids
        ),
        "metrics": metrics,
        "rows": rows[:500]
    }


# Export CSV results
@app.get("/api/export/{batch}")
def export(batch: str):
    with closing(db()) as con:
        rows = con.execute(
            "SELECT session_id,verdict,reason FROM results WHERE batch=?",
            (batch,)
        ).fetchall()

    if not rows:
        raise HTTPException(404, "No such upload")

    out = io.StringIO()
    w = csv.writer(out)

    w.writerow(["session_id", "verdict", "reason"])

    for r in rows:
        w.writerow([
            "'" + v if v.startswith(("=", "+", "-", "@")) else v
            for v in r
        ])

    return Response(
        out.getvalue(),
        media_type="text/csv",
        headers={
            "Content-Disposition": "attachment; filename=results.csv"
        }
    )


# Session input validation
class Session(BaseModel):
    session_id: str = Field(min_length=1, max_length=80)
    pc_name: str = Field("", max_length=80)

    network_packet_size: float = Field(
        ge=0, allow_inf_nan=False
    )

    protocol_type: str
    login_attempts: int = Field(ge=0)

    session_duration: float = Field(
        ge=0, allow_inf_nan=False
    )

    encryption_used: str
    ip_reputation_score: float = Field(ge=0, le=1)
    failed_logins: int = Field(ge=0)
    browser_type: str
    unusual_time_access: int = Field(ge=0, le=1)


# Common prediction logic
def process_session(s: Session):
    import pandas as pd

    verdict, reason = detector.score(
        pd.DataFrame([s.model_dump()])
    )[0]

    save([
        (
            "",
            "online",
            datetime.now().isoformat(timespec="seconds"),
            s.session_id,
            s.pc_name,
            verdict,
            reason
        )
    ])

    return {
        "verdict": verdict,
        "reason": reason
    }


# Dashboard session checking
@app.post("/api/sessions")
def add_session(s: Session):
    return process_session(s)


# External PC session checking (API key protected)
@app.post(
    "/api/external/sessions",
    dependencies=[Depends(guard)]
)
def add_external_session(s: Session):
    return process_session(s)


# Dashboard live monitoring
@app.get("/api/sessions")
def recent():
    with closing(db()) as con:
        return [
            dict(r)
            for r in con.execute(
                "SELECT id,time,session_id,pc_name,verdict,reason FROM results"
                " WHERE source='online' ORDER BY id DESC LIMIT 50"
            )
        ]
