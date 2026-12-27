import os, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ["IDS_DB"] = str(Path(tempfile.mkdtemp()) / "t.db")
os.environ.pop("IDS_API_KEY", None)

from fastapi.testclient import TestClient
import server

local = TestClient(server.app, client=("127.0.0.1", 5000))
remote = TestClient(server.app, client=("10.0.0.9", 5000))


def upload(name):
    with open(ROOT / "samples" / name, "rb") as f:
        return local.post("/api/upload", files={"file": (name, f)})


def test_unseen_file_matches_reported_scores():
    d = upload("1_unseen_with_answers.csv").json()
    assert d["metrics"] == server.detector.test_metrics
    assert d["seen_in_training"] == 0


def test_without_answers_gives_same_flags():
    a = upload("1_unseen_with_answers.csv").json()
    b = upload("2_unseen_without_answers.csv").json()
    assert a["counts"] == b["counts"] and b["metrics"] is None


def test_demo_cases():
    got = {r["session_id"]: r["verdict"] for r in upload("3_demo_cases.csv").json()["rows"]}
    assert got == {"DEMO_normal": "PASSED", "DEMO_password_guessing": "FLAGGED",
                   "DEMO_many_attempts": "FLAGGED", "DEMO_risky_ip": "FLAGGED",
                   "DEMO_bot_browser": "FLAGGED", "DEMO_slow_attacker": "PASSED",
                   "DEMO_bad_data": "CHECK"}


def test_wrong_file_is_rejected():
    r = local.post("/api/upload", files={"file": ("x.csv", b"a,b\n1,2\n")})
    assert r.status_code == 422 and "Missing columns" in r.json()["detail"]


def test_other_pc_needs_key(monkeypatch):
    assert remote.get("/api/sessions").status_code == 401
    monkeypatch.setenv("IDS_API_KEY", "k1")
    assert remote.get("/api/sessions", headers={"X-API-Key": "nope"}).status_code == 401
    assert remote.get("/api/sessions", headers={"X-API-Key": "k1"}).status_code == 200


def test_export():
    batch = upload("3_demo_cases.csv").json()["batch"]
    assert "DEMO_risky_ip,FLAGGED" in local.get(f"/api/export/{batch}").text
