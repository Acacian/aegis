# Policy Templates

Ready-to-use governance policies for common AI agent use cases. Copy one and customize it.

| Template | Use Case | Risk Profile |
|----------|----------|-------------|
| [crm-agent.yaml](crm-agent.yaml) | Salesforce, HubSpot, CRM agents | Read=auto, Write=approve, Delete=block |
| [code-agent.yaml](code-agent.yaml) | Coding assistants (Cursor, Copilot) | Read=auto, Write=approve, Shell=high, Deploy=block |
| [financial-agent.yaml](financial-agent.yaml) | Payments, invoicing, accounting | View=auto, Small payments=approve, Transfers=critical |
| [browser-agent.yaml](browser-agent.yaml) | Browser automation (Playwright) | Navigate=auto, Click=approve, JS eval=block |
| [data-pipeline.yaml](data-pipeline.yaml) | ETL, database operations | SELECT=auto, INSERT=approve, DROP=block |
| [devops-agent.yaml](devops-agent.yaml) | CI/CD, infrastructure, deployments | Monitor=auto, Deploy=approve, Destroy=block |
| [healthcare-agent.yaml](healthcare-agent.yaml) | Healthcare, EHR, patient data (HIPAA) | Search=auto, PHI=approve, Delete=block |
| [education-agent.yaml](education-agent.yaml) | EdTech, LMS, tutoring, student records (FERPA) | Course reads=auto, Student records/grades=approve, Export/Delete=block |
| [ecommerce-agent.yaml](ecommerce-agent.yaml) | Online stores, orders, inventory | View=auto, Refund=approve, Delete=block |
| [support-agent.yaml](support-agent.yaml) | Customer support, tickets, escalation | Read=auto, Respond=approve, Delete=block |
| [research-agent.yaml](research-agent.yaml) | Web research, document analysis | Search=auto, Publish=approve, Delete=block |

## Usage

```python
from aegis import Policy, Runtime

policy = Policy.from_yaml("policies/crm-agent.yaml")
runtime = Runtime(executor=your_executor, policy=policy)
```

## Customizing

Each template is a starting point. Common customizations:

- Change `approval: block` to `approval: approve` if you want human review instead of hard blocks
- Add `conditions` for time-based or parameter-based rules
- Adjust `param_gt`/`param_lte` thresholds for your use case
- Add `match: { target: "specific_system" }` to scope rules to particular targets
- Rules are **first-match-wins**: put a rule with `conditions` *above* any unconditional rule for the same action type, or it will never be reached (`tests/test_policy_templates.py` checks the bundled templates for this)

See the [Policy Writing Guide](https://acacian.github.io/aegis/guides/policies/) for full syntax.
