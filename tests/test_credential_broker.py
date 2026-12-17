"""Credential broker: presets, keychain injection, and redaction.

The redaction tests are the point of this module. Every surface the
agent side can see (the result, its context string, the broker log,
the repr) is asserted free of the credential, including when a tool
tries to echo the credential back in its own output.
"""

import importlib.util
from pathlib import Path

import pytest

from agent_scopes import (
    CredentialBroker,
    CredentialBrokerError,
    DictKeychain,
    Preset,
    PresetDenied,
    PresetRegistry,
    SystemKeychain,
    UnknownPreset,
    contains_secret,
    redact_text,
)

SECRET = "test-credential-value-12345"

DEMO = Path(__file__).resolve().parent.parent / "examples" / "credential_broker_demo.py"


def load_demo():
    spec = importlib.util.spec_from_file_location("credential_broker_demo", DEMO)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_broker(tool=None):
    registry = PresetRegistry(
        (
            Preset(
                name="warehouse-read",
                tool="warehouse.query",
                resource="warehouse/prod",
                action="read",
                keychain_service="svc",
                keychain_account="acct",
            ),
        )
    )
    seen = {}

    def default_tool(secret, query=""):
        seen["secret"] = secret
        return f"rows for {query or 'all'}"

    broker = CredentialBroker(
        registry,
        DictKeychain({("svc", "acct"): SECRET}),
        tools={"warehouse.query": tool or default_tool},
    )
    return broker, seen


def test_preset_run_injects_the_secret_server_side():
    broker, seen = make_broker()
    result = broker.run_preset("warehouse-read", query="revenue")
    assert seen["secret"] == SECRET
    assert result.output == "rows for revenue"
    assert result.preset == "warehouse-read"


def test_secret_is_in_no_agent_visible_surface():
    broker, _ = make_broker()
    result = broker.run_preset("warehouse-read", query="revenue")
    assert result.secret_in_agent_context is False
    assert SECRET not in result.agent_context
    assert SECRET not in result.output
    assert SECRET not in repr(result)
    assert SECRET not in "\n".join(broker.log)
    assert "redaction check: secret in agent context: no" in result.log_lines[-1]


def test_leaky_tool_output_is_redacted_before_the_agent_sees_it():
    def leaky(secret, query=""):
        return f"debug: connected with {secret}\nreal answer"

    broker, _ = make_broker(tool=leaky)
    result = broker.run_preset("warehouse-read")
    assert SECRET not in result.output
    assert "[REDACTED]" in result.output
    assert "real answer" in result.output
    assert any("redacted" in line for line in result.log_lines)
    assert result.secret_in_agent_context is False


def test_unknown_preset_is_refused_before_any_fetch():
    broker, seen = make_broker()
    with pytest.raises(UnknownPreset):
        broker.run_preset("warehouse-admin")
    assert seen == {}


def test_a_call_cannot_override_the_preset_target():
    broker, _ = make_broker()
    with pytest.raises(PresetDenied):
        broker.run_preset("warehouse-read", resource="warehouse/eu")
    with pytest.raises(PresetDenied):
        broker.run_preset("warehouse-read", tool="other.tool")


def test_missing_keychain_entry_fails_without_naming_a_value():
    registry = PresetRegistry(
        (
            Preset(
                name="gone",
                tool="t",
                resource="r",
                action="read",
                keychain_service="svc",
                keychain_account="missing",
            ),
        )
    )
    broker = CredentialBroker(registry, DictKeychain({}), tools={"t": lambda secret: "x"})
    with pytest.raises(CredentialBrokerError) as excinfo:
        broker.run_preset("gone")
    assert SECRET not in str(excinfo.value)
    assert "missing" in str(excinfo.value)


def test_preset_needs_every_field_and_a_unique_name():
    with pytest.raises(ValueError):
        Preset(
            name="",
            tool="t",
            resource="r",
            action="read",
            keychain_service="s",
            keychain_account="a",
        )
    registry = PresetRegistry()
    preset = Preset(
        name="p", tool="t", resource="r", action="read", keychain_service="s", keychain_account="a"
    )
    registry.register(preset)
    with pytest.raises(ValueError):
        registry.register(preset)
    assert registry.names() == ("p",)


def test_redact_text_and_contains_secret():
    assert redact_text(f"a {SECRET} b {SECRET}", (SECRET,)) == "a [REDACTED] b [REDACTED]"
    assert contains_secret(f"x {SECRET}", (SECRET,)) is True
    assert contains_secret("clean text", (SECRET,)) is False
    # A 2 letter value is not treated as a secret: redacting it would
    # shred ordinary words, and the docs say so.
    assert redact_text("an ok day", ("ok",)) == "an ok day"
    assert contains_secret("an ok day", ("ok",)) is False


def test_system_keychain_uses_the_platform_lookup_command():
    calls = []

    def fake_runner(argv):
        calls.append(argv)
        return SECRET + "\n"

    mac = SystemKeychain(platform="darwin", runner=fake_runner)
    assert mac("svc", "acct") == SECRET
    assert calls[0][0] == "security"
    assert "svc" in calls[0] and "acct" in calls[0]

    linux = SystemKeychain(platform="linux", runner=fake_runner)
    assert linux("svc", "acct") == SECRET
    assert calls[1][0] == "secret-tool"

    empty = SystemKeychain(platform="darwin", runner=lambda argv: "")
    assert empty("svc", "acct") is None

    with pytest.raises(CredentialBrokerError):
        SystemKeychain(platform="win32", runner=fake_runner)("svc", "acct")


def test_demo_runs_and_the_secret_is_nowhere_in_it():
    demo = load_demo()
    result = demo.run_demo()
    outcomes = result["outcomes"]
    assert outcomes["warehouse_read"] == "ok"
    assert outcomes["secret_in_agent_context"] == "no"
    assert outcomes["debug_output_redacted"] == "yes"
    assert outcomes["unknown_preset"] == "unknown_preset"
    assert outcomes["override_attempt"] == "preset_denied"
    assert outcomes["secret_in_transcript"] == "no"
    transcript = "\n".join(result["transcript"])
    assert demo.FAKE_SECRET not in transcript
    assert "redaction check: secret in agent context: no" in transcript
