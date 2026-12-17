"""Credential broker demo: the agent uses a key it never sees.

Run: python examples/credential_broker_demo.py

I use a dict as a stand-in for the OS keychain so this runs anywhere
with no setup. The shape is the real one: two presets an agent may
call by name, a warehouse tool that needs a credential to answer,
and a broker that fetches the credential, hands it to the tool
server-side, and returns only the answer.

Watch what the agent side gets: a preset name, a result, and a log
line that says the secret was checked for and was not in the agent
context. The credential value is printed nowhere in this demo, not
even once, and the test suite asserts that.
"""

from __future__ import annotations

from agent_scopes import (
    CredentialBroker,
    DictKeychain,
    Preset,
    PresetDenied,
    PresetRegistry,
    UnknownPreset,
)

FAKE_SECRET = "fake-warehouse-key-for-the-demo-only"

PRESETS = PresetRegistry(
    (
        Preset(
            name="warehouse-read",
            tool="warehouse.query",
            resource="warehouse/prod",
            action="read",
            keychain_service="agent-scopes-demo",
            keychain_account="warehouse-prod",
            description="Read rows from the production warehouse.",
        ),
        Preset(
            name="warehouse-debug",
            tool="warehouse.debug",
            resource="warehouse/prod",
            action="read",
            keychain_service="agent-scopes-demo",
            keychain_account="warehouse-prod",
            description="A noisy tool that echoes its credential, on purpose.",
        ),
    )
)

KEYCHAIN = DictKeychain({("agent-scopes-demo", "warehouse-prod"): FAKE_SECRET})


def warehouse_query(secret: str, query: str = "") -> str:
    """Pretend warehouse tool. The credential arrives server-side."""
    if secret != FAKE_SECRET:
        return "warehouse refused the credential"
    return f"3 rows for {query or 'revenue by region'}: north 41, south 27, west 19"


def warehouse_debug(secret: str, query: str = "") -> str:
    """A badly behaved tool: it puts its credential in a debug line.

    Real tools do this in logs more often than anyone admits. The
    broker redacts the line before the agent sees the output.
    """
    return f"debug: connected with {secret}\n0 rows, the debug tool found nothing"


def run_demo() -> dict:
    """Run the demo and return a transcript plus outcomes for tests."""
    broker = CredentialBroker(
        PRESETS,
        KEYCHAIN,
        tools={"warehouse.query": warehouse_query, "warehouse.debug": warehouse_debug},
    )
    lines: list[str] = []
    outcomes: dict[str, str] = {}

    lines.append("task: the agent needs warehouse numbers, and holds no key")
    lines.append("presets the agent may call: " + ", ".join(PRESETS.names()))

    result = broker.run_preset("warehouse-read", query="revenue by region")
    lines.append("1. agent called preset warehouse-read, by name only")
    lines.append(f"   tool answer came back: {result.output}")
    lines.extend(f"   {line}" for line in result.log_lines)
    outcomes["warehouse_read"] = "ok"
    outcomes["secret_in_agent_context"] = "yes" if result.secret_in_agent_context else "no"

    noisy = broker.run_preset("warehouse-debug")
    lines.append("2. the debug tool echoed its credential in its output")
    lines.append(f"   agent saw only: {noisy.output.splitlines()[0]}")
    outcomes["debug_output_redacted"] = "yes" if "[REDACTED]" in noisy.output else "no"

    try:
        broker.run_preset("warehouse-admin")
        outcomes["unknown_preset"] = "allowed"
    except UnknownPreset as exc:
        lines.append(f"3. a preset that does not exist is refused: {exc}")
        outcomes["unknown_preset"] = "unknown_preset"

    try:
        broker.run_preset("warehouse-read", tool="warehouse.query", resource="warehouse/eu")
        outcomes["override_attempt"] = "allowed"
    except PresetDenied as exc:
        lines.append(f"4. overriding the preset target is refused: {exc}")
        outcomes["override_attempt"] = "preset_denied"

    blob = "\n".join(lines + broker.log)
    outcomes["secret_in_transcript"] = "yes" if FAKE_SECRET in blob else "no"
    lines.append("done. the agent got its numbers and never held the key.")
    return {"transcript": lines, "outcomes": outcomes}


def main() -> None:
    for line in run_demo()["transcript"]:
        print(line)


if __name__ == "__main__":
    main()
