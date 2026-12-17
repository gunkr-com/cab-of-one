"""Harness delegation: starting the generated subagents and skills is not a tenant write.

Regression for the guard classifying every Agent and Skill call as an unknown-admin write:
``impact-analyst`` was refused before planning (``not_planned``) and a skill before the
change was opened (``no_open_change``). Only the exact harness names become not-admin, in
the shared S3 classifier, so the guard, the Post/Failure audit hook and ``cab audit`` agree.
Everything else stays fail-closed: other agent types and skills, malformed inputs, nested
delegation from a subagent, and every actual write at every stage.

Fixtures: ``test_guard.Project`` and ``test_cli.CabProject`` under <repo>/.local/test-tmp,
fictional Contoso data, synthetic hook events. No model runs here.

    python3 -m pytest -q tests/test_delegation.py
"""

from __future__ import annotations

import unittest
from typing import Any

from cab_of_one.runtime import classify
from cab_of_one.runtime.classify import (
    HARNESS_AGENTS,
    HARNESS_SKILLS,
    classify_tool_call,
    tier_floor,
)
from cab_of_one.setup import render
from test_cli import TARGET, CabProject, set_value
from test_guard import CHANGE_ID, OPERATOR, SLUG, Project, code_of

S3 = {"adapters": {"enabled": ["simtenant"]}, "tiers": {"critical_patterns": []}}
AGENT_DONE = {"content": [{"type": "text", "text": "fixture handback"}]}
SUBAGENT = {"agent_id": "agent-verifier-01", "agent_type": "verifier"}


def agent(role: Any, tool: str = "Agent", **extra: Any) -> dict[str, Any]:
    data: dict[str, Any] = {"description": "Fixture task", "prompt": f"Change {CHANGE_ID}."}
    if role is not None:
        data["subagent_type"] = role
    data.update(extra)
    return data


def skill(name: Any) -> dict[str, Any]:
    return {} if name is None else {"skill": name}


def kind(tool: str, tool_input: Any, policy: Any = S3) -> tuple[str, bool]:
    r = classify_tool_call(tool, tool_input, policy=policy, read_file=None)
    return r.kind, r.unknown


# --------------------------------------------------------------------------- classifier


class ClassifierTests(unittest.TestCase):
    def test_harness_names_match_the_rendered_agents_and_skills(self) -> None:
        self.assertEqual(HARNESS_AGENTS, frozenset(render.CORE_AGENTS))
        self.assertEqual(HARNESS_SKILLS, frozenset(render.CORE_SKILLS))
        self.assertEqual(HARNESS_AGENTS, frozenset(render.AGENT_TOOLS))

    def test_exact_harness_agents_and_skills_are_not_admin(self) -> None:
        for tool in ("Agent", "Task"):
            for name in sorted(HARNESS_AGENTS):
                with self.subTest(tool=tool, name=name):
                    self.assertEqual(kind(tool, agent(name, tool)), ("not-admin", False))
        for name in sorted(HARNESS_SKILLS):
            with self.subTest(skill=name):
                self.assertEqual(kind("Skill", skill(name)), ("not-admin", False))
        r = classify_tool_call("Agent", agent("impact-analyst"), policy=S3, read_file=None)
        self.assertIsNone(tier_floor(r, S3))

    def test_other_or_malformed_delegation_stays_unknown_admin(self) -> None:
        cases = [
            ("Agent", agent("general-purpose")),
            ("Agent", agent("Explore")),
            ("Agent", agent(None)),
            ("Agent", agent("Impact-Analyst")),
            ("Agent", agent(" impact-analyst")),
            ("Agent", agent("cab-of-one:impact-analyst")),
            ("Agent", agent(["impact-analyst"])),
            ("Agent", agent(7)),
            ("Agent", {"skill": "change"}),
            ("Task", agent("general-purpose", "Task")),
            ("Skill", skill("cab-of-one:cab-of-one")),
            ("Skill", skill("change ")),
            ("Skill", skill(None)),
            ("Skill", {"name": "change"}),
            ("Skill", {"subagent_type": "verifier"}),
            ("WebFetch", {"subagent_type": "verifier", "skill": "change"}),
            ("agent", agent("verifier")),
        ]
        for tool, tool_input in cases:
            with self.subTest(tool=tool, tool_input=tool_input):
                self.assertEqual(kind(tool, tool_input), ("write", True))
        self.assertEqual(kind("Agent", ["subagent_type", "verifier"]), ("write", True))

    def test_ordinary_launch_shapes_are_not_admin(self) -> None:
        for tool_input in (
            {"subagent_type": "impact-analyst"},
            agent("impact-analyst"),
            agent("impact-analyst", model="sonnet"),
            agent("impact-analyst", run_in_background=True),
            agent("verifier", run_in_background=False, model="opus"),
        ):
            for tool in ("Agent", "Task"):
                with self.subTest(tool=tool, tool_input=tool_input):
                    self.assertEqual(kind(tool, tool_input), ("not-admin", False))

    def test_launch_options_with_authority_or_unknown_fields_stay_unknown(self) -> None:
        for extra in (
            {"resume": "agent-01"},
            {"isolation": "worktree"},
            {"mode": "bypassPermissions"},
            {"mode": "plan"},
            {"team_name": "contoso-ops"},
            {"name": "helper"},
            {"cwd": "/"},
            {"future_option": True},
            {"run_in_background": "true"},
            {"run_in_background": 1},
            {"model": 5},
            {"description": None},
            {"prompt": ["Change CHG-0001."]},
        ):
            for tool in ("Agent", "Task"):
                with self.subTest(tool=tool, extra=extra):
                    self.assertEqual(kind(tool, agent("impact-analyst", **extra)), ("write", True))

    def test_unusable_policy_still_fails_closed(self) -> None:
        bad = {"classifier": {"not_admin_tools": ["Bash"]}}
        self.assertEqual(kind("Agent", agent("impact-analyst"), bad), ("write", True))
        self.assertEqual(kind("Skill", skill("change"), bad), ("write", True))

    def test_delegation_tool_names(self) -> None:
        self.assertEqual(classify.DELEGATION_TOOLS, frozenset({"Agent", "Task", "Skill"}))


# --------------------------------------------------------------------------- guard


class GuardStageTests(unittest.TestCase):
    """The live sequence: no change, an opened (draft) change, planned, approved."""

    def setUp(self) -> None:
        self.p = Project(self)

    def allowed(self, tool: str, tool_input: dict[str, Any], **kw: Any) -> bool:
        return self.p.decide(self.p.event(tool, tool_input, **kw)).allowed

    def code(self, tool: str, tool_input: dict[str, Any], **kw: Any) -> str | None:
        return code_of(self.p.decide(self.p.event(tool, tool_input, **kw)))

    def test_no_open_change(self) -> None:
        p = self.p
        self.assertEqual(code_of(p.decide(p.bash(set_value("u-1007", "Sales")))), "no_open_change")
        self.assertTrue(self.allowed("Skill", skill("change")))
        self.assertTrue(self.allowed("Skill", skill("readonly-probes")))
        self.assertTrue(self.allowed("Agent", agent("impact-analyst")))
        self.assertTrue(self.allowed("Agent", agent("impact-analyst", run_in_background=True)))
        self.assertEqual(self.code("Agent", agent("general-purpose")), "no_open_change")
        self.assertEqual(self.code("Skill", skill("deploy")), "no_open_change")
        isolated = agent("impact-analyst", isolation="worktree")
        self.assertEqual(self.code("Agent", isolated), "no_open_change")
        self.assertFalse((p.project / ".cab" / "state" / "active.json").exists())

    def test_opened_change_allows_preparation_but_not_writes(self) -> None:
        p = self.p
        p.store().new_change(CHANGE_ID, SLUG, OPERATOR)
        before = p.state_bytes()
        for tool, tool_input in (
            ("Skill", skill("change-intake")),
            ("Agent", agent("impact-analyst")),
            ("Agent", agent("runbook-author")),
            ("Task", agent("impact-analyst", "Task")),
            ("Skill", skill("tiering")),
        ):
            with self.subTest(tool=tool, tool_input=tool_input):
                self.assertTrue(self.allowed(tool, tool_input))
        self.assertEqual(p.state_bytes(), before)
        self.assertEqual(code_of(p.decide(p.bash(set_value("u-1007", "Sales")))), "not_planned")
        self.assertEqual(self.code("Agent", agent("general-purpose")), "not_planned")
        self.assertEqual(self.code("Skill", skill("deploy")), "not_planned")
        doc = p.doc()
        self.assertEqual((doc["state"], doc["units"], doc["inflight"]), ("draft", [], None))

    def test_planned_change_allows_review_but_write_needs_approval(self) -> None:
        p = self.p
        p.prepare("normal", targets=(TARGET,), review=None, approve=False)
        self.assertTrue(self.allowed("Agent", agent("safety-reviewer")))
        self.assertTrue(self.allowed("Skill", skill("blocker-catalog")))
        command = set_value("u-1007", "Sales")
        self.assertEqual(code_of(p.decide(p.bash(command))), "approval_missing")
        self.assertIsNone(p.doc()["inflight"])

    def test_approved_change_unknown_agent_never_reserves(self) -> None:
        p = self.p
        p.prepare("normal", targets=(TARGET,))
        before = p.state_bytes()
        self.assertTrue(self.allowed("Agent", agent("verifier")))
        self.assertTrue(self.allowed("Agent", agent("recorder")))
        self.assertFalse(self.allowed("Agent", agent("general-purpose")))
        self.assertFalse(self.allowed("Skill", skill("deploy")))
        self.assertFalse(self.allowed("Agent", agent("verifier", mode="bypassPermissions")))
        self.assertFalse(self.allowed("Task", agent("recorder", "Task", resume="agent-01")))
        self.assertEqual(p.state_bytes(), before)
        self.assertFalse(p.inflight_exists())

    def test_subagents_cannot_delegate(self) -> None:
        p = self.p
        p.prepare("normal", targets=(TARGET,))
        for tool, tool_input in (
            ("Agent", agent("runbook-author")),
            ("Task", agent("verifier", "Task")),
            ("Skill", skill("tiering")),
            ("Agent", agent("general-purpose")),
        ):
            with self.subTest(tool=tool, tool_input=tool_input):
                self.assertEqual(self.code(tool, tool_input, extra=SUBAGENT), "subagent_write")
        self.assertEqual(
            self.code("Agent", agent("verifier"), extra={"agent_id": ""}), "subagent_write"
        )


# --------------------------------------------------------------------------- audit parity


class AuditParityTests(unittest.TestCase):
    """Post/Failure classify like the guard: an allowed harness start is not a write."""

    def setUp(self) -> None:
        self.p = CabProject(self)
        self.p.targets = (TARGET,)

    def test_allowed_harness_start_never_halts_the_change(self) -> None:
        p = self.p
        p.store().new_change(CHANGE_ID, SLUG, OPERATOR)
        before = p.state_bytes()
        posts = len(p.rows("post"))
        for tool, tool_input in (
            ("Agent", agent("impact-analyst")),
            ("Skill", skill("change-intake")),
        ):
            ev = p.event(tool, tool_input)
            self.assertTrue(p.decide(ev).allowed)
            self.assertEqual(p.audit("post", p.post(ev, AGENT_DONE)), (0, ""))
            self.assertEqual(p.audit("fail", p.failure(ev, "fixture failure")), (0, ""))
        self.assertEqual(p.state_bytes(), before)
        self.assertEqual(len(p.rows("post")), posts)
        self.assertIsNone(p.doc()["halted"])

    def test_unknown_agent_result_without_a_reservation_still_halts(self) -> None:
        p = self.p
        p.prepare("normal", targets=(TARGET,))
        ev = p.event("Agent", agent("general-purpose"))
        self.assertFalse(p.decide(ev).allowed)
        p.audit("post", p.post(ev, AGENT_DONE))
        self.assertEqual(p.doc()["halted"]["code"], "unguarded_write")


if __name__ == "__main__":
    unittest.main()
