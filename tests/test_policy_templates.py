"""Tests for the bundled policy templates in ``policies/``.

Policies are first-match-wins, so a rule placed after an unconditional rule
that matches the same actions can never fire. That mistake is easy to make
and silent at runtime, so every bundled template is checked for it here.
"""

from __future__ import annotations

import fnmatch
from datetime import UTC, datetime, tzinfo
from pathlib import Path

import pytest

import aegis.core.conditions as conditions_module
from aegis.core.action import Action
from aegis.core.policy import Approval, Policy, PolicyRule
from aegis.core.risk import RiskLevel

POLICIES_DIR = Path(__file__).resolve().parent.parent / "policies"
TEMPLATES = sorted(POLICIES_DIR.glob("*.yaml"))


def _covers(earlier: PolicyRule, later: PolicyRule) -> bool:
    """True if ``earlier`` matches every action that ``later`` could match."""
    if earlier.conditions:
        return False
    return (
        fnmatch.fnmatchcase(later.match_type, earlier.match_type)
        and fnmatch.fnmatchcase(later.match_target, earlier.match_target)
        and fnmatch.fnmatchcase(later.match_agent, earlier.match_agent)
    )


def find_shadowed_rules(policy: Policy) -> list[tuple[str, str]]:
    """Return ``(unreachable_rule, shadowing_rule)`` name pairs."""
    shadowed = []
    for i, later in enumerate(policy.rules):
        for earlier in policy.rules[:i]:
            if _covers(earlier, later):
                shadowed.append((later.name, earlier.name))
                break
    return shadowed


def _freeze_clock(monkeypatch: pytest.MonkeyPatch, hour: int, minute: int = 0) -> None:
    frozen = datetime(2026, 3, 21, hour, minute, tzinfo=UTC)

    class _FrozenDatetime(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> datetime:
            return frozen

    monkeypatch.setattr(conditions_module, "datetime", _FrozenDatetime)


def test_templates_are_discovered():
    assert len(TEMPLATES) >= 10


@pytest.mark.parametrize("path", TEMPLATES, ids=lambda p: p.name)
def test_template_loads_with_named_rules(path: Path):
    policy = Policy.from_yaml(path)
    assert policy.rules, f"{path.name} has no rules"
    names = [rule.name for rule in policy.rules]
    assert all(names), f"{path.name} has a rule without a name"
    assert len(names) == len(set(names)), f"{path.name} has duplicate rule names"


@pytest.mark.parametrize("path", TEMPLATES, ids=lambda p: p.name)
def test_template_has_no_unreachable_rules(path: Path):
    shadowed = find_shadowed_rules(Policy.from_yaml(path))
    assert not shadowed, f"{path.name}: unreachable rules (first match wins): " + ", ".join(
        f"'{rule}' is shadowed by '{by}'" for rule, by in shadowed
    )


def test_shadow_detector_flags_conditional_rule_after_catch_all():
    policy = Policy(
        rules=[
            PolicyRule(name="all_reads", match_type="read"),
            PolicyRule(name="night_reads", match_type="read", conditions={"time_after": "22:00"}),
        ]
    )
    assert find_shadowed_rules(policy) == [("night_reads", "all_reads")]


def test_shadow_detector_allows_conditional_rule_first():
    policy = Policy(
        rules=[
            PolicyRule(name="night_reads", match_type="read", conditions={"time_after": "22:00"}),
            PolicyRule(name="all_reads", match_type="read"),
            PolicyRule(name="writes", match_type="write"),
        ]
    )
    assert find_shadowed_rules(policy) == []


# -- healthcare-agent.yaml ---


def test_healthcare_after_hours_phi_escalates_to_critical(monkeypatch: pytest.MonkeyPatch):
    policy = Policy.from_yaml(POLICIES_DIR / "healthcare-agent.yaml")
    policy._cache_maxsize = 0  # evaluate against the frozen clock every time

    _freeze_clock(monkeypatch, 23, 30)
    decision = policy.evaluate(Action(type="access_phi", target="ehr"))
    assert decision.matched_rule == "after_hours_phi"
    assert decision.risk_level == RiskLevel.CRITICAL

    _freeze_clock(monkeypatch, 2, 0)
    decision = policy.evaluate(Action(type="access_phi", target="ehr"))
    assert decision.matched_rule == "after_hours_phi"

    _freeze_clock(monkeypatch, 14, 0)
    decision = policy.evaluate(Action(type="access_phi", target="ehr"))
    assert decision.matched_rule == "access_phi_high"
    assert decision.risk_level == RiskLevel.HIGH


# -- education-agent.yaml ---


@pytest.mark.parametrize(
    ("action_type", "params", "expected_rule", "expected_approval"),
    [
        ("view_course_material", {}, "view_course_material_auto", Approval.AUTO),
        ("search_catalog", {}, "search_catalog_auto", Approval.AUTO),
        ("search_library", {}, "search_library_auto", Approval.AUTO),
        ("search_oer", {}, "search_oer_auto", Approval.AUTO),
        ("view_student_record", {"count": 1}, "view_student_record_approve", Approval.APPROVE),
        ("view_student_record", {"count": 200}, "view_student_record_bulk", Approval.APPROVE),
        ("modify_grade", {}, "modify_grade_approve", Approval.APPROVE),
        ("generate_content", {}, "generate_content_approve", Approval.APPROVE),
        ("send_message", {}, "send_message_approve", Approval.APPROVE),
        ("export_gradebook", {}, "export_student_data_block", Approval.BLOCK),
        ("bulk_update", {}, "bulk_operation_block", Approval.BLOCK),
        ("share_external", {}, "share_external_block", Approval.BLOCK),
        ("delete_student_record", {}, "delete_block", Approval.BLOCK),
    ],
)
def test_education_template_decisions(action_type, params, expected_rule, expected_approval):
    policy = Policy.from_yaml(POLICIES_DIR / "education-agent.yaml")
    decision = policy.evaluate(Action(type=action_type, target="lms", params=params))
    assert decision.matched_rule == expected_rule
    assert decision.approval == expected_approval


@pytest.mark.parametrize(
    "action_type",
    [
        "search",
        "search_student_records",
        "search_library_borrowers",
        "view_course_roster",
        "view_course_gradebook",
    ],
)
def test_education_template_does_not_auto_approve_other_reads(action_type):
    policy = Policy.from_yaml(POLICIES_DIR / "education-agent.yaml")
    decision = policy.evaluate(Action(type=action_type, target="lms"))
    assert decision.approval == Approval.APPROVE


def test_education_bulk_roster_read_is_high_risk():
    policy = Policy.from_yaml(POLICIES_DIR / "education-agent.yaml")
    decision = policy.evaluate(
        Action(type="view_student_record", target="sis", params={"count": 500})
    )
    assert decision.risk_level == RiskLevel.HIGH
