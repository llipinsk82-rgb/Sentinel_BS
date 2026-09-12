from importlib import import_module


def test_packages_are_importable() -> None:
    assert import_module("sentinel_bs_shared")
    assert import_module("sentinel_bs_hub")
    assert import_module("sentinel_bs_agent")
