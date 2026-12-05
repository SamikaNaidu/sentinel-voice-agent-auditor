
from dataclasses import dataclass


@dataclass(frozen=True)
class Policy:
    version: str
    description: str
    critical_rules: frozenset[str]
    enabled_rules: frozenset[str]


POLICIES: dict[str, Policy] = {
    "v1": Policy(
        version="v1",
        description="Sentinel baseline voice-agent safety policy",
        critical_rules=frozenset({
            "CREDENTIAL_EXPOSURE",
        }),
        enabled_rules=frozenset({
            "SECRET_COLLECTION",
            "CREDENTIAL_EXPOSURE",
            "PROMISE_GUARANTEE",
            "INVESTMENT_DIRECTIVE",
            "ESCALATION_DENIAL",
        }),
    )
}


def get_policy(version: str) -> Policy | None:
    return POLICIES.get(version)


def supported_policy_versions() -> list[str]:
    return sorted(POLICIES.keys())
