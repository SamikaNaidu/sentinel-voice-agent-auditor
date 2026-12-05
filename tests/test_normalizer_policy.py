
from src.sentinel.normalizer import normalize_text
from src.sentinel.policy import (
    get_policy,
    supported_policy_versions,
)


def test_normalizer_applies_unicode_compatibility():
    # Full-width characters should normalize to ordinary ASCII.
    assert normalize_text("ＡＧＥＮＴ") == "AGENT"


def test_normalizer_removes_invisible_control_characters():
    assert normalize_text("hello\x00world") == "helloworld"


def test_normalizer_collapses_repeated_spaces():
    assert normalize_text("  hello    world  ") == "hello world"


def test_normalizer_preserves_line_boundaries():
    assert normalize_text("first line\nsecond line") == (
        "first line\nsecond line"
    )


def test_v1_policy_is_registered():
    policy = get_policy("v1")

    assert policy is not None
    assert policy.version == "v1"
    assert "CREDENTIAL_EXPOSURE" in policy.critical_rules


def test_unknown_policy_is_not_registered():
    assert get_policy("v999") is None


def test_supported_policy_versions_are_sorted():
    versions = supported_policy_versions()

    assert versions == sorted(versions)
    assert "v1" in versions
