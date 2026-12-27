from aitriage.heuristics import classify, max_severity
from aitriage.profiles import build_profiles, load_events

from helpers import attempts, scanner


def profile_for(events, ip):
    return next(p for p in build_profiles(events) if p.ip == ip)


def test_profiles_group_by_ip_and_count():
    events = attempts("1.1.1.1", [("root", "a"), ("root", "b")]) + scanner("2.2.2.2")
    profiles = {p.ip: p for p in build_profiles(events)}
    assert profiles["1.1.1.1"].auth_attempts == 2
    assert profiles["1.1.1.1"].unique_passwords == 2
    assert profiles["2.2.2.2"].silent_connections == 1
    assert profiles["2.2.2.2"].auth_attempts == 0


def test_busiest_attacker_comes_first():
    events = scanner("2.2.2.2") + attempts("1.1.1.1", [("root", "a")] * 3)
    assert [p.ip for p in build_profiles(events)] == ["1.1.1.1", "2.2.2.2"]


def test_span_seconds_uses_timestamps():
    p = profile_for(attempts("1.1.1.1", [("root", "a"), ("root", "b"), ("root", "c")]), "1.1.1.1")
    assert p.span_seconds == 2.0


def test_scanner_is_low_severity_active_scanning():
    b = classify(profile_for(scanner("1.1.1.1"), "1.1.1.1"))
    assert (b.behavior, b.severity, b.techniques) == ("scanner", "low", ("T1595",))


def test_password_spraying_detected():
    pairs = [(f"user{i}", "Summer2026!") for i in range(8)]
    b = classify(profile_for(attempts("1.1.1.1", pairs), "1.1.1.1"))
    assert b.behavior == "password_spraying"
    assert b.techniques == ("T1110.003",)
    assert b.severity == "medium"


def test_high_volume_spraying_is_high():
    pairs = [(f"user{i}", "x") for i in range(60)]
    assert classify(profile_for(attempts("1.1.1.1", pairs), "1.1.1.1")).severity == "high"


def test_dictionary_attack_detected():
    pairs = [("root", f"pass{i}") for i in range(10)]
    b = classify(profile_for(attempts("1.1.1.1", pairs), "1.1.1.1"))
    assert (b.behavior, b.severity, b.techniques) == ("dictionary_attack", "medium", ("T1110.001",))


def test_key_probing_detected_and_scaled():
    few = classify(profile_for(attempts("1.1.1.1", [("git", None)] * 3, method="publickey"), "1.1.1.1"))
    many = classify(profile_for(attempts("2.2.2.2", [("git", None)] * 12, method="publickey"), "2.2.2.2"))
    assert few.behavior == many.behavior == "key_probing"
    assert (few.severity, many.severity) == ("low", "medium")


def test_single_common_login_is_low_opportunistic():
    b = classify(profile_for(attempts("1.1.1.1", [("root", "root")]), "1.1.1.1"))
    assert (b.behavior, b.severity) == ("opportunistic_probe", "low")


def test_tripping_abuse_limits_raises_severity():
    events = scanner("1.1.1.1") + [{"event": "connection_rejected", "src_ip": "1.1.1.1", "reason": "max_connections_per_ip"}]
    b = classify(profile_for(events, "1.1.1.1"))
    assert b.severity == "medium"
    assert any("abuse limits" in r for r in b.reasons)


def test_max_severity():
    assert max_severity("low", "high") == "high"
    assert max_severity("medium", "low") == "medium"


def test_load_events_skips_garbage(tmp_path):
    path = tmp_path / "e.jsonl"
    path.write_text('{"event": "x"}\nnot json\n[1]\n{"event": "y"')
    events, skipped = load_events([str(path)])
    assert [e["event"] for e in events] == ["x"]
    assert skipped == 3
