# Examples

Runnable examples demonstrating Aegis with different frameworks and use cases.

> **Want to try without installing?** [Open the Playground](https://acacian.github.io/aegis/playground/) — runs Aegis entirely in your browser.

## No External Dependencies

These examples run with just `pip install agent-aegis`:

| Example | Description | What You'll See |
|---------|-------------|----------------|
| [`quickstart.py`](quickstart.py) | Basic policy engine demo with dry-run executor | Execution plan + risk levels + audit log |
| [`conditions_demo.py`](conditions_demo.py) | Time-based, weekday, and param conditions | Conditional rule matching in action |
| [`salesforce_demo.py`](salesforce_demo.py) | Real-world CRM governance scenario | Full Salesforce workflow with policy gates |
| [`mcp_demo.py`](mcp_demo.py) | MCP tool call governance with per-server policies | MCP server-aware policy evaluation |
| [`multi_agent_demo.py`](multi_agent_demo.py) | Org → team → agent policy hierarchy | Conflict detection + most-restrictive-wins |
| [`compliance_demo.py`](compliance_demo.py) | SOC2/GDPR/HIPAA audit trail evidence | Full audit export for compliance review |
| [`saas_ops_demo.py`](saas_ops_demo.py) | AI support agent handling customer tickets | Tiered access: view=auto, refund=approve, delete=block |
| [`terminal_demo.py`](terminal_demo.py) | Colorized terminal demo for GIF recording | Terminal-friendly visual flow |
| [`security_hardening_demo.py`](security_hardening_demo.py) | Fail-closed security pattern | Defense-in-depth policy design |
| [`hot_reload_demo.py`](hot_reload_demo.py) | Policy hot-reload at runtime | Change policies without restart |
| [`webhook_audit_demo.py`](webhook_audit_demo.py) | Stream audit events to webhooks | External audit integration |
| [`retry_rollback_demo.py`](retry_rollback_demo.py) | Retry with exponential backoff | Fail-safe execution patterns |
| [`multi_executor_demo.py`](multi_executor_demo.py) | Multi-domain executor governance | CRM + Code + Browser under one policy |
| [`batch_eval_demo.py`](batch_eval_demo.py) | Batch evaluation with perf metrics | High-throughput policy evaluation |
| [`fastapi_middleware_demo.py`](fastapi_middleware_demo.py) | FastAPI middleware governance | HTTP method → risk level mapping |
| [`rate_limit_demo.py`](rate_limit_demo.py) | Rate-limiting with rolling window | Three-tier soft/hard limits |
| [`slack_approval_demo.py`](slack_approval_demo.py) | Slack approval handler pattern | Human-in-the-loop via Slack |
| [`enterprise_sso_demo.py`](enterprise_sso_demo.py) | Enterprise RBAC governance | Admin/developer/viewer roles |
| [`observability_demo.py`](observability_demo.py) | DataDog, OTel, Prometheus integration | Monitoring platform bridges |
| [`hooks_demo.py`](hooks_demo.py) | RuntimeHooks lifecycle callbacks | on_decision, on_approval, on_execute |

## Framework Integrations

These require additional dependencies (`pip install 'agent-aegis[all]'`):

| Example | Framework | Description |
|---------|-----------|-------------|
| [`httpx_demo.py`](httpx_demo.py) | httpx | REST API governance with httpbin.org |
| [`browser_demo.py`](browser_demo.py) | Playwright | Browser automation with approval gates |
| [`langchain_demo.py`](langchain_demo.py) | LangChain | Governed LangChain tool execution |
| [`crewai_demo.py`](crewai_demo.py) | CrewAI | CrewAI agent with governed tools |
| [`openai_agents_demo.py`](openai_agents_demo.py) | OpenAI Agents SDK | `@governed_tool` decorator pattern |
| [`anthropic_demo.py`](anthropic_demo.py) | Anthropic Claude | Govern Claude `tool_use` calls |

## Running

```bash
# Basic examples (no extra deps)
python examples/quickstart.py
python examples/conditions_demo.py
python examples/salesforce_demo.py

# httpx example
pip install 'agent-aegis[httpx]'
python examples/httpx_demo.py

# Browser example (requires Playwright)
pip install 'agent-aegis[playwright]'
playwright install chromium
python examples/browser_demo.py
```

## Policy Templates

Pre-built YAML policies for common industries. Use as starting points:

```python
from aegis import Policy, Runtime
policy = Policy.from_yaml("policies/crm-agent.yaml")
```

See [`policies/`](../policies/) for the full library: CRM, Code Agent, Financial, Browser, Data Pipeline, DevOps, Healthcare, E-Commerce, Support.

## Expected Output

Running `quickstart.py`:

```
============================================================
  EXECUTION PLAN
============================================================
  5 actions | 2 auto-approved, 2 need approval, 1 blocked
  ...

============================================================
  RESULTS
============================================================
  navigate  → SUCCESS (auto-approved, low risk)
  read      → SUCCESS (auto-approved, low risk)
  write     → SUCCESS (approved, medium risk)
  bulk_update → SUCCESS (approved, high risk)
  delete    → BLOCKED (critical risk, policy blocks this)

============================================================
  AUDIT LOG
============================================================
  navigate | risk=LOW      | decision=auto     | result=SUCCESS
  read     | risk=LOW      | decision=auto     | result=SUCCESS
  write    | risk=MEDIUM   | decision=approve  | result=SUCCESS
  ...
```
