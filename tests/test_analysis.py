import pandas as pd

from main import calculate_risk_score, classify_risk, choose_response, analyze_logs


def test_risk_score_is_bounded_and_increases_with_events():
    low = calculate_risk_score(1, 0, 0, event_threshold=5)
    high = calculate_risk_score(10, 0, 0, event_threshold=5)
    assert 0 <= low <= 100
    assert 0 <= high <= 100
    assert high > low


def test_classify_risk_boundaries():
    thresholds = {"medium": 20, "high": 40, "critical": 70}
    assert classify_risk(10, thresholds) == "low"
    assert classify_risk(20, thresholds) == "medium"
    assert classify_risk(40, thresholds) == "high"
    assert classify_risk(70, thresholds) == "critical"


def test_response_depends_on_risk_level():
    assert choose_response("critical") == "BLOCK_SIMULATED_AND_NOTIFY"
    assert choose_response("high") == "NOTIFY"
    assert choose_response("medium") == "LOG_EVENT"
    assert choose_response("low") == "NO_ACTION"


def test_analyze_logs_correlates_ip_event_counts_without_api():
    df = pd.DataFrame({"src_ip": ["203.0.113.10"] * 6 + ["198.51.100.2"]})
    results = analyze_logs(df, api_key="", event_threshold=5)
    by_ip = {item["ip_address"]: item for item in results}
    assert by_ip["203.0.113.10"]["events_count"] == 6
    assert by_ip["203.0.113.10"]["risk_level"] == "medium"
    assert by_ip["198.51.100.2"]["events_count"] == 1


def test_empty_dataframe_returns_empty_result():
    assert analyze_logs(pd.DataFrame(), api_key="") == []
