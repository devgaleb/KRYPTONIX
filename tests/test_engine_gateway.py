import tempfile
from pathlib import Path
import engine_gateway as eg


def test_store_ingests_event_and_verifies_evidence(tmp_path, monkeypatch):
    monkeypatch.setattr(eg, 'DB_PATH', tmp_path / 'test.db')
    store = eg.Store()
    result = store.ingest({'source': 'pytest', 'host': 'test-host', 'category': 'identity', 'action': 'authentication_failure'})
    assert result['accepted'] is True
    assert result['event_hash']
    assert store.verify_ledger()['valid'] is True


def test_authentication_burst_rule_triggers_in_test_store(tmp_path, monkeypatch):
    monkeypatch.setattr(eg, 'DB_PATH', tmp_path / 'burst.db')
    store = eg.Store()
    detections = []
    for _ in range(5):
        detections = store.ingest({'source': 'pytest', 'host': 'burst-host', 'category': 'identity', 'action': 'authentication_failure'})['detections']
    assert any(item.get('rule_id') == 'AUTH-BURST-01' for item in detections)


def test_high_detection_creates_incident_and_alert_action(tmp_path, monkeypatch):
    monkeypatch.setattr(eg, 'DB_PATH', tmp_path / 'response.db')
    store = eg.Store()
    result = {}
    for _ in range(5):
        result = store.ingest({'source': 'pytest', 'host': 'response-host', 'category': 'identity', 'action': 'authentication_failure'})
    detection = next(item for item in result['detections'] if item['rule_id'] == 'AUTH-BURST-01')
    assert detection['response'] == 'analyst_alert_queued'
    assert detection['containment'] == 'human_authorisation_required'
    incident = store.db.execute('SELECT * FROM incidents WHERE detection_id=?', (detection['id'],)).fetchone()
    assert incident is not None
    action = store.db.execute('SELECT * FROM response_actions WHERE incident_id=?', (incident['id'],)).fetchone()
    assert action['action'] == 'analyst_alert_queued'
    assert action['outcome'] == 'queued'
    assert store.verify_ledger()['valid'] is True
