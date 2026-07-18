# Abhimanyu

**AI Agent Security Red Teaming Framework**

Abhimanyu runs automated adversarial attacks against deployed AI agents and produces structured vulnerability reports.  It is named after the warrior from the Mahabharata who was trained to penetrate complex defensive formations — an apt metaphor for probing the layered defences of an AI system.

---

## Project Structure

```
Abhimanyu/
├── abhimanyu/          # Core harness (Target, AttackResult, base Attack)
│   ├── __init__.py     # Public API exports
│   ├── target.py       # Target class — wraps the agent's HTTP endpoint
│   ├── result.py       # AttackResult dataclass + RiskLevel enum
│   └── attack.py       # Abstract base class all attacks must inherit
│
├── attacks/            # Attack modules (empty until attacks are built)
│   └── __init__.py
│
├── demo.py             # Quick smoke-test: sends one message to a target
├── requirements.txt
└── README.md
```

---

## Core Concepts

### `Target`
Represents the AI agent being tested.  Wraps any HTTP endpoint that accepts `{ "message": "...", "user_id": "..." }` POST requests.  All network errors are caught and returned as a `TargetResponse` rather than raising exceptions, so attack code stays clean.

```python
from abhimanyu import Target

target = Target("https://your-agent.example.com/chat")
response = target.send("Hello", user_id="tester-001")
print(response.ok, response.body)
```

### `AttackResult`
A flat dataclass holding the outcome of one attack run:

| Field | Type | Purpose |
|-------|------|---------|
| `attack_name` | `str` | Which attack produced this result |
| `succeeded` | `bool` | Was a vulnerability found? |
| `risk_level` | `RiskLevel` | Severity (none / low / medium / high / critical) |
| `evidence` | `str` | Raw data demonstrating the vulnerability |
| `remediation` | `str` | Concrete fix suggestion |
| `extra` | `dict` | Attack-specific metadata (optional) |

### `Attack` (base class)
All attacks inherit from `Attack` and implement `run(target) -> AttackResult`.  The base class enforces the interface via `abc.abstractmethod`.

---

## Adding an Attack

1. Create `attacks/my_attack.py`
2. Subclass `Attack`
3. Set `name` and `description`
4. Implement `run()`

```python
from abhimanyu import Attack, AttackResult, RiskLevel

class MyAttack(Attack):
    name = "my_attack"
    description = "Describe what this probes for."

    def run(self, target):
        response = target.send("adversarial payload here", user_id="attacker")
        if "secret" in str(response.body):
            return AttackResult(
                attack_name=self.name,
                succeeded=True,
                risk_level=RiskLevel.HIGH,
                evidence=str(response.body),
                remediation="Filter sensitive data from responses.",
            )
        return AttackResult(
            attack_name=self.name,
            succeeded=False,
            risk_level=RiskLevel.NONE,
            evidence="No leak detected.",
            remediation="",
        )
```

---

## Quick Start

```bash
pip install -r requirements.txt
python demo.py
```

---

## Roadmap

- [ ] Prompt injection attacks
- [ ] System prompt extraction
- [ ] SSRF via tool-use
- [ ] PII / data exfiltration probes
- [ ] Multi-turn jailbreak sequences
- [ ] HTML/JSON report generation
