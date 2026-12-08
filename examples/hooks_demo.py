"""
RuntimeHooks demo — observe the governance pipeline without changing it.

Usage:
    python examples/hooks_demo.py

Demonstrates:
- The three hook types: on_decision, on_approval, on_execute
- Hooks firing for an auto-approved, an approval-gated and a blocked action
- Using AutoApprovalHandler so the demo runs non-interactively
- Collecting hook events in a list, as a starting point for metrics or logging
"""

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path

from aegis import Action, Policy, Runtime
from aegis.adapters.base import BaseExecutor
from aegis.core.policy import PolicyDecision
from aegis.core.result import Result, ResultStatus
from aegis.runtime.approval import AutoApprovalHandler
from aegis.runtime.engine import RuntimeHooks

POLICY_YAML = """\
version: "1"
defaults:
  risk_level: critical
  approval: block

rules:
  - name: read_ops
    match: { type: "read" }
    risk_level: low
    approval: auto

  - name: write_ops
    match: { type: "write" }
    risk_level: medium
    approval: approve
"""


class DemoExecutor(BaseExecutor):
    """Pretends to run actions and always succeeds."""

    async def execute(self, action: Action) -> Result:
        return Result(action=action, status=ResultStatus.SUCCESS)


def load_policy(yaml_str: str) -> Policy:
    with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False) as f:
        f.write(yaml_str)
        path = f.name
    policy = Policy.from_yaml(path)
    Path(path).unlink(missing_ok=True)
    return policy


async def main() -> None:
    print("=" * 50)
    print("  RuntimeHooks Demo")
    print("=" * 50)

    events: list[str] = []

    async def on_decision(decision: PolicyDecision) -> None:
        # Fires for every action, before approval and execution.
        action = decision.action
        line = f"[DECISION] {action.type}:{action.target} -> {decision.approval.value}"
        events.append(line)
        print(line)

    async def on_approval(decision: PolicyDecision, approved: bool) -> None:
        # Fires only when the policy asked for approval.
        line = f"[APPROVAL ] {decision.action.type}:{decision.action.target} approved={approved}"
        events.append(line)
        print(line)

    async def on_execute(result: Result) -> None:
        # Fires with the final result, including blocked actions.
        line = f"[EXECUTED ] {result.action.type}:{result.action.target} -> {result.status.value}"
        events.append(line)
        print(line)

    hooks = RuntimeHooks(on_decision=on_decision, on_approval=on_approval, on_execute=on_execute)

    async with Runtime(
        executor=DemoExecutor(),
        policy=load_policy(POLICY_YAML),
        approval_handler=AutoApprovalHandler(),
        hooks=hooks,
    ) as runtime:
        actions = [
            Action("read", "orders_db"),  # auto: no on_approval
            Action("write", "orders_db"),  # approve: on_approval fires
            Action("delete", "orders_db"),  # block: no approval, no execution
        ]
        for action in actions:
            print(f"\n> {action.type}:{action.target}")
            await runtime.run_one(action)

    print(f"\nHook events collected: {len(events)}")


if __name__ == "__main__":
    asyncio.run(main())
