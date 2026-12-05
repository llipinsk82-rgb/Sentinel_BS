import pytest

from sentinel_bs_shared.rollback_guard import Decision, Trial, decide

OLD = "a" * 40
NEW = "b" * 40
OTHER = "c" * 40


@pytest.mark.parametrize("selected,now,confirmed,expected", [
    (NEW, 99, None, Decision.WAIT),
    (NEW, 99, OLD, Decision.WAIT),
    (NEW, 99, OTHER, Decision.WAIT),
    (NEW, 99, NEW, Decision.CONFIRM),
    (NEW, 100, None, Decision.ROLLBACK),
    (NEW, 100, NEW, Decision.ROLLBACK),
    (NEW, 101, NEW, Decision.ROLLBACK),
    (OLD, 101, NEW, Decision.ALREADY_RESTORED),
    (OTHER, 101, NEW, Decision.CONFLICT),
    (None, 101, NEW, Decision.CONFLICT),
])
def test_trial_decisions(selected, now, confirmed, expected):
    assert decide(Trial(OLD, NEW, 100), selected=selected, now=now,
                  confirmed=confirmed) is expected


@pytest.mark.parametrize("previous,target,deadline", [
    (OLD, OLD, 100), ("bad", NEW, 100), (OLD, NEW.upper(), 100),
    (OLD, NEW, 0), (OLD, NEW, float("nan")), (OLD, NEW, float("inf")),
])
def test_invalid_trials(previous, target, deadline):
    with pytest.raises(ValueError):
        Trial(previous, target, deadline)


@pytest.mark.parametrize("now", [-1, float("nan"), float("inf")])
def test_invalid_clock(now):
    with pytest.raises(ValueError):
        decide(Trial(OLD, NEW, 100), selected=NEW, now=now)
