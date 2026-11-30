from sentinel_ai.store import SentinelStore


def test_sentinel_store_persists_cases_notes_rules_iocs_and_settings(tmp_path):
    store = SentinelStore(tmp_path / "sentinel.sqlite")

    assert store.get_threshold() == 0.58
    store.set_threshold(0.72)
    assert store.get_threshold() == 0.72

    case = store.update_case("INC-ABC123", "Investigating", "analyst.one")
    assert case["status"] == "Investigating"
    note = store.add_note("INC-ABC123", "analyst.one", "Validated the synthetic evidence.")
    assert store.list_notes("INC-ABC123")[0]["note_id"] == note["note_id"]

    rule = store.create_rule(
        {
            "name": "Repeated SSH failures",
            "feature": "failed_logins",
            "operator": "gte",
            "value": 6,
            "enabled": True,
        }
    )
    assert store.list_rules(enabled_only=True)[0]["rule_id"] == rule["rule_id"]
    assert store.set_rule_enabled(rule["rule_id"], False) is True
    assert store.list_rules(enabled_only=True) == []
    assert store.delete_rule(rule["rule_id"]) is True

    ioc = store.create_ioc("198.51.100.250", "Test indicator", 0.91)
    assert store.list_ioc_indicators() == ["198.51.100.250"]
    assert store.delete_ioc(ioc["ioc_id"]) is True
    assert store.list_ioc_indicators() == []


def test_sentinel_store_persists_authorised_ingested_events(tmp_path):
    store = SentinelStore(tmp_path / "sentinel.sqlite")
    store.save_ingested_events([{"event_id": "AUTH-TEST-1", "risk_score": 0.8}])
    assert store.list_ingested_events()[0]["event_id"] == "AUTH-TEST-1"
