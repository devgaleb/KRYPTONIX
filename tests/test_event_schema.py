import pytest
from collectors.event_schema import Event, MAX_EVENT_BYTES


def test_event_normalises_required_fields_and_generates_ids():
    result = Event(source='sensor', host='host-1', category='process', action='started').normalise()
    assert result['source'] == 'sensor'
    assert result['event_id']
    assert result['timestamp']
    assert result['attributes'] == {}


@pytest.mark.parametrize('field', ['source', 'host', 'category', 'action'])
def test_event_rejects_missing_required_field(field):
    values = dict(source='s', host='h', category='c', action='a')
    values[field] = '  '
    with pytest.raises(ValueError):
        Event(**values).normalise()


def test_event_rejects_non_object_attributes():
    with pytest.raises(ValueError, match='attributes'):
        Event('s', 'h', 'c', 'a', attributes=['not', 'an', 'object']).normalise()


def test_event_rejects_oversized_payload():
    with pytest.raises(ValueError, match='size limit'):
        Event('s', 'h', 'c', 'a', attributes={'blob': 'x' * MAX_EVENT_BYTES}).normalise()


def test_event_bounds_string_fields():
    result = Event('s' * 300, 'h', 'c', 'a').normalise()
    assert len(result['source']) == 200
