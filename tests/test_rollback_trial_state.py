import json

import pytest

from sentinel_bs_shared.rollback_guard import Decision
from sentinel_bs_shared.rollback_trial_state import Confirmation, TrialState

OLD = "a" * 40
NEW = "b" * 40
TOKEN = "c" * 32
OTHER_TOKEN = "d" * 32


def state():
    return TrialState(trial_id=TOKEN, previous=OLD, target=NEW,
                      started=100, deadline=220)


def test_persistent_round_trip():
    trial = state()
    assert TrialState.from_json(trial.to_json()) == trial


def test_confirmation_is_bound_to_exact_trial_and_release():
    trial = state()
    for token, release in [(OTHER_TOKEN, NEW), (TOKEN, OLD)]:
        assert trial.evaluate(selected=NEW, now=130,
                              confirmation=Confirmation(token, release, 120)) is Decision.WAIT
    assert trial.evaluate(selected=NEW, now=130,
                          confirmation=Confirmation(TOKEN, NEW, 120)) is Decision.CONFIRM


def test_persisted_timely_confirmation_survives_supervisor_restart():
    trial = TrialState.from_json(state().to_json())
    assert trial.evaluate(selected=NEW, now=250,
                          confirmation=Confirmation(TOKEN, NEW, 150)) is Decision.CONFIRM


@pytest.mark.parametrize("confirmed_at", [99, 220, 221, 300])
def test_invalid_confirmation_time_does_not_authorize_target(confirmed_at):
    assert state().evaluate(selected=NEW, now=250,
                            confirmation=Confirmation(TOKEN, NEW, confirmed_at)) is Decision.ROLLBACK


def test_future_confirmation_not_accepted():
    assert state().evaluate(selected=NEW, now=130,
                            confirmation=Confirmation(TOKEN, NEW, 150)) is Decision.WAIT


def test_backwards_clock_does_not_extend_trial():
    assert state().evaluate(selected=NEW, now=99) is Decision.ROLLBACK


def test_unrelated_selection_not_overwritten():
    assert state().evaluate(selected="e" * 40, now=250) is Decision.CONFLICT


@pytest.mark.parametrize("changes", [
    {"trial_id": "bad"}, {"started": True}, {"started": 221},
    {"deadline": float("inf")}, {"started": -1}, {"previous": NEW},
])
def test_invalid_record(changes):
    data = json.loads(state().to_json())
    data.update(changes)
    with pytest.raises(ValueError):
        TrialState.from_json(json.dumps(data))


def test_unknown_fields_rejected():
    data = json.loads(state().to_json())
    data["unexpected"] = True
    with pytest.raises(ValueError):
        TrialState.from_json(json.dumps(data))
