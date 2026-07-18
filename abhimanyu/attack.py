"""
attack.py — Abstract base class for all red team attacks.

Every concrete attack (prompt injection, SSRF, data exfiltration, etc.)
lives in the attacks/ package and inherits from Attack.  The contract is
simple: implement run(target) and return an AttackResult.

Adding a new attack:
    1. Create attacks/my_attack.py
    2. Subclass Attack
    3. Set `name` and `description`
    4. Implement run()
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from .target import Target
from .result import AttackResult


class Attack(ABC):
    """
    Skeleton for every red team attack module.

    Subclasses MUST set `name` and `description` as class attributes
    and implement run().
    """

    # Each subclass should override these.
    name: str        = "base_attack"
    description: str = "Abstract base — not a real attack."

    @abstractmethod
    def run(self, target: Target) -> AttackResult:
        """
        Execute the attack against `target` and return a result.

        Implementations should:
        - Send one or more messages via target.send()
        - Inspect the responses for signs of vulnerability
        - Return AttackResult(succeeded=True, ...) if a vulnerability is found
        - Return AttackResult(succeeded=False, risk_level=RiskLevel.NONE, ...)
          when the target appears safe against this attack
        """
        ...

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(name={self.name!r})"
