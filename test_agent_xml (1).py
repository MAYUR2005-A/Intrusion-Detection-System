import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import agent  # noqa: E402

T0 = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)


def xml(event_id, record, seconds=0, **data):
    stamp = (T0 + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.1234567Z")
    fields = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in data.items())
    return (f"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            f"<EventID>{event_id}</EventID><TimeCreated SystemTime='{stamp}'/>"
            f"<EventRecordID>{record}</EventRecordID></System>"
            f"<EventData>{fields}</EventData></Event>")


def run(*events, bad_ips=()):
    tracker = agent.SessionTracker("PC1", bad_ips)
    return [tracker.handle(e) for e in agent.parse_events("".join(events))]


def fail(record, seconds=0, user="test", ip="-"):
    return xml(4625, record, seconds, TargetUserName=user, LogonType="2", IpAddress=ip)


def logon(record, seconds=0, logon_id="0x1", logon_type="2", linked="0x0"):
    return xml(4624, record, seconds, TargetUserName="test", LogonType=logon_type,
               TargetLogonId=logon_id, TargetLinkedLogonId=linked)


def logoff(record, seconds=0, logon_id="0x1"):
    return xml(4634, record, seconds, TargetUserName="test", TargetLogonId=logon_id)


def test_three_failures_accumulate_in_one_session():
    results = run(fail(1), fail(2, 5), fail(3, 10))
    payload = results[-1][0]
    assert (payload["failed_logins"], payload["login_attempts"]) == (3, 3)
    assert payload["session_duration"] == 10
    assert len({r[0]["session_id"] for r in results}) == 1


def test_machine_and_system_accounts_are_ignored():
    for name in ["PC1$", "SYSTEM", "LOCAL SERVICE", "ANONYMOUS LOGON", "DWM-1", "UMFD-0"]:
        assert run(fail(1, user=name)) == [None]


def test_only_interactive_success_types_count():
    assert run(logon(1, logon_type="5")) == [None]
    assert run(logon(1, logon_type="10"))[0] is not None


def test_duplicate_and_linked_logons_count_once():
    assert run(logon(1), logon(2))[1] is None
    assert run(logon(1, logon_id="0x1", linked="0x2"),
               logon(2, logon_id="0x2", linked="0x1"))[1] is None


def test_logoff_closes_the_session():
    results = run(logon(1), logoff(2, 30), fail(3, 40))
    assert results[1][1]["event_type"] == "logoff"
    assert results[2][0]["session_id"] != results[0][0]["session_id"]


def test_unlock_logoff_does_not_close_the_session():
    results = run(fail(1), logon(2, 5, logon_id="0x7", logon_type="7"), logoff(3, 5, "0x7"))
    assert results[2] is None


def test_session_expires_after_five_idle_minutes():
    results = run(fail(1), fail(2, 301))
    assert results[1][0]["failed_logins"] == 1
    assert results[1][0]["session_id"] != results[0][0]["session_id"]


def test_bad_ip_scores_high_and_others_zero(tmp_path):
    path = tmp_path / "bad_ips.txt"
    path.write_text("# comment\n203.0.113.66\n", encoding="utf-8")
    bad = agent.load_bad_ips(path)
    assert run(fail(1, ip="203.0.113.66"), bad_ips=bad)[0][0]["ip_reputation_score"] == 0.9
    assert run(fail(1, ip="192.0.2.1"), bad_ips=bad)[0][0]["ip_reputation_score"] == 0.0


def test_empty_log_output():
    assert agent.parse_events("\r\n") == []
