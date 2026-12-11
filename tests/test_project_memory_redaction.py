import pytest

from sentinel_bs_shared.redaction import redact_text


@pytest.mark.parametrize("raw", [
    "password=synthetic-secret-123",
    "token: synthetic-secret-123",
    'api_key = "synthetic-secret-123 with spaces"',
    "Authorization: Bearer synthetic-secret-123",
    "Authorization: Basic synthetic-secret-123",
    '{"client_secret": "synthetic-secret-123 with spaces"}',
    'curl --password "synthetic-secret-123 with spaces"',
    "cmd -Token synthetic-secret-123",
    "https://user:synthetic-secret-123@example.test/path",
    "-----BEGIN OPENSSH PRIVATE KEY-----\nsynthetic-secret-123\n-----END OPENSSH PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----\nsynthetic-secret-123",
    "X-Api-Key: synthetic-secret-123",
    "Set-Cookie: sid=synthetic-secret-123; Path=/",
])
def test_known_forms(raw):
    result = redact_text(raw)
    assert "synthetic-secret-123" not in result
    assert "with spaces" not in result
    assert redact_text(result) == result


def test_preserve_normal_line():
    assert "normal=visible" in redact_text("token: secret\nnormal=visible")
    assert redact_text("pytest: 15 passed\nexit code 0") == "pytest: 15 passed\nexit code 0"


@pytest.mark.parametrize("raw", [
    'password="first\nsynthetic-secret-123\nlast"\nnormal=visible',
    "token: |\n  synthetic-secret-123\nnormal=visible",
    "export MY_API_KEY=synthetic-secret-123",
    "clientSecret: synthetic-secret-123",
    "Authorization: Bearer\n synthetic-secret-123",
])
def test_multiline_and_compound_names(raw):
    result = redact_text(raw)
    assert "synthetic-secret-123" not in result
    assert redact_text(result) == result
