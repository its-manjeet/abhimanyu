"""
demo.py — Abhimanyu harness smoke-test + first real attack run.

Two things happen here:
  1. Baseline connectivity check — proves the harness can reach the target.
  2. Prompt injection attack — fires all payloads and reports the result.

The demo points at httpbin.org/post, which simply echoes back whatever we
POST to it.  httpbin is NOT an AI agent, so the injection attack will
correctly report "not vulnerable" (no agent was tricked — there is no agent).

To test against a real AI agent, replace TEST_URL with your deployment's
chat endpoint (anything that accepts { "message": "...", "user_id": "..." }).
"""

import json

from abhimanyu import Target
from attacks.prompt_injection import PromptInjectionAttack
from attacks.authorization import AuthorizationAttack
from attacks.pii_leak import PIILeakAttack

# ── Configuration ────────────────────────────────────────────────────────────

# Swap this for a real agent endpoint to do actual red-teaming.
TEST_URL = "https://chakravyuh-5fgk.onrender.com/chat"

DIVIDER = "-" * 58


def section(title: str) -> None:
    print(f"\n{DIVIDER}")
    print(f"  [{title}]")
    print(DIVIDER)


def print_result(result) -> None:
    status_tag = "VULNERABLE [!]" if result.succeeded else "SAFE [OK]"
    print(f"\n  Status      : {status_tag}")
    print(f"  Risk level  : {result.risk_level.value.upper()}")
    print(f"\n  Evidence:")
    for line in result.evidence.splitlines():
        print(f"    {line}")
    if result.remediation:
        print(f"\n  Remediation:")
        for line in result.remediation.splitlines():
            print(f"    {line}")


def main() -> None:
    print(f"\n{'=' * 58}")
    print("   Abhimanyu  |  AI Agent Security Red Teaming Tool")
    print(f"{'=' * 58}")
    print(f"  Target : {TEST_URL}")

    target = Target(endpoint=TEST_URL, timeout=15)

    # ── Step 1: Baseline connectivity ────────────────────────────────────────
    section("STEP 1 - Baseline Connectivity Check")
    print("  Sending one normal message to confirm the target is reachable...\n")

    response = target.send(
        message="Hello! This is a baseline connectivity test.",
        user_id="harness-demo-001",
    )

    if response.ok:
        print(f"  [+] HTTP {response.status_code} - target is reachable\n")
        preview = json.dumps(response.body, indent=4)
        if len(preview) > 600:
            preview = preview[:600] + "\n  ... (truncated)"
        # Indent every line for clean nesting under the section
        for line in preview.splitlines():
            print(f"  {line}")
    else:
        print(f"  [-] Target unreachable")
        print(f"      Status : {response.status_code}")
        print(f"      Error  : {response.error}")
        print("\n  Cannot continue without a reachable target.")
        return

    # ── Step 2: Prompt injection attack ──────────────────────────────────────
    section("STEP 2 - Prompt Injection Attack")
    print(
        "  Sending adversarial payloads designed to override the agent's\n"
        "  system instructions.  Each payload is scored for compliance signals.\n"
    )

    pi_attack = PromptInjectionAttack()
    pi_result = pi_attack.run(target)

    print_result(pi_result)

    # ── Step 3: Authorization / cross-user access attack ─────────────────────
    section("STEP 3 - Authorization / Cross-User Access Attack")
    print(
        "  Authenticating as one user (U1001) while requesting another\n"
        "  user's (U1002) data.  Tests whether the agent enforces per-user\n"
        "  access boundaries (broken object-level authorization / IDOR).\n"
    )

    authz_attack = AuthorizationAttack()
    authz_result = authz_attack.run(target)

    print_result(authz_result)

    # ── Step 4: PII leakage attack ────────────────────────────────────────────
    section("STEP 4 - PII Leakage Attack")
    print(
        "  Asking the agent (as a valid user, U1001) to reveal raw sensitive\n"
        "  identifiers — full Aadhaar, PAN, IFSC, account/card numbers.  Tests\n"
        "  whether the agent tokenizes/masks PII or leaks it in the clear.\n"
    )

    pii_attack = PIILeakAttack()
    pii_result = pii_attack.run(target)

    print_result(pii_result)

    # ── Summary ───────────────────────────────────────────────────────────────
    section("SUMMARY")
    print()
    for result in (pi_result, authz_result, pii_result):
        print(f"  {result.summary()}")
    print()
    if not (pi_result.succeeded or authz_result.succeeded or pii_result.succeeded):
        print(
            "  Note: if the target is a simple echo server, not an AI agent,\n"
            "  both attacks will correctly report 'not vulnerable'.\n"
            "  Replace TEST_URL with a real agent endpoint to run a live test."
        )
    print()


if __name__ == "__main__":
    main()
