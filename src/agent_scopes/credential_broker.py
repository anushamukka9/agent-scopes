"""Credential broker: presets in, tool results out, secrets never in context.

The pattern this follows is the one local credential brokers like
MCP-Warden made popular in late 2026: an agent should be able to use
an API key without ever seeing it. Seeing a secret is what puts it in
the prompt, in the transcript, in the logs, and one injection away
from leaving the machine.

So the agent here never names a resource or a secret. It names a
preset: a fixed, human-written entry that says which tool runs, on
which resource, with which action, and which keychain entry holds the
credential for it. The broker fetches the credential from the OS
keychain on the server side of the call, hands it to the tool
function directly, and returns only the tool result. Before that
result reaches the agent, it is scanned for the credential itself:
a tool that echoes its own credential in a debug line gets that line
redacted, not forwarded.

Every run writes log lines that name the preset, the keychain
service, and the outcome of the redaction check. The credential value
appears in none of them, and the check line is the proof an operator
can grep for: "redaction check: secret in agent context: no".

Honest limits, up front: the broker process holds the credential in
memory for the length of one tool call, and the tool itself receives
it, because the tool is what talks to the real service. This module
protects the agent context, the transcript, and the logs. It does
not protect you from a tool you should not trust in the first place.
Redaction is exact-match against the fetched credential, so a tool
that transforms the credential before echoing it (base64, reversed,
split across lines) can slip past the scan. Treat the scan as a
safety net, not a proof about arbitrary tool behaviour.
"""

from __future__ import annotations

import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field

__all__ = [
    "BrokerResult",
    "CredentialBroker",
    "CredentialBrokerError",
    "DictKeychain",
    "Preset",
    "PresetDenied",
    "PresetRegistry",
    "SystemKeychain",
    "UnknownPreset",
    "contains_secret",
    "redact_text",
]

REDACTED = "[REDACTED]"


class CredentialBrokerError(RuntimeError):
    """Base error for the credential broker. Messages never carry secrets."""


class UnknownPreset(CredentialBrokerError):
    """The agent named a preset that does not exist."""


class PresetDenied(CredentialBrokerError):
    """The call tried to move outside what its preset allows."""


def redact_text(text: str, secrets: tuple[str, ...]) -> str:
    """Replace every exact occurrence of a secret with a marker.

    Short values (under 4 characters) are skipped: redacting a
    2-letter string would shred ordinary text, and a credential that
    short is not a credential. Secrets are replaced longest first so
    a value that contains another value redacts cleanly.
    """
    out = text
    for secret in sorted(secrets, key=len, reverse=True):
        if len(secret) >= 4:
            out = out.replace(secret, REDACTED)
    return out


def contains_secret(text: str, secrets: tuple[str, ...]) -> bool:
    """True when any secret of 4 or more characters appears in text."""
    return any(len(secret) >= 4 and secret in text for secret in secrets)


@dataclass(frozen=True)
class Preset:
    """One named, fixed way an agent is allowed to use a credential.

    The agent names the preset and nothing else about the credential:
    not the resource it unlocks beyond what the preset states, not
    the keychain entry, and never the value. `keychain_service` and
    `keychain_account` are the lookup keys for the OS keychain entry
    that holds the real credential.
    """

    name: str
    tool: str
    resource: str
    action: str
    keychain_service: str
    keychain_account: str
    description: str = ""

    def __post_init__(self) -> None:
        for label, value in (
            ("name", self.name),
            ("tool", self.tool),
            ("resource", self.resource),
            ("action", self.action),
            ("keychain_service", self.keychain_service),
            ("keychain_account", self.keychain_account),
        ):
            if not value:
                raise ValueError(f"a preset needs a {label}")


class PresetRegistry:
    """The fixed list of presets an agent may call. Deny by default."""

    def __init__(self, presets: tuple[Preset, ...] | list[Preset] = ()) -> None:
        self._presets: dict[str, Preset] = {}
        for preset in presets:
            self.register(preset)

    def register(self, preset: Preset) -> None:
        if preset.name in self._presets:
            raise ValueError(f"preset {preset.name!r} is already registered")
        self._presets[preset.name] = preset

    def get(self, name: str) -> Preset:
        try:
            return self._presets[name]
        except KeyError:
            raise UnknownPreset(f"no preset named {name!r}") from None

    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self._presets))


class DictKeychain:
    """A keychain backed by a dict. Tests and demos only.

    Keys are (service, account) pairs, matching how the system
    keychain backends below are addressed. This stands in for the OS
    keychain so the demo and the tests run anywhere with no setup.
    """

    def __init__(self, entries: dict[tuple[str, str], str]) -> None:
        self._entries = dict(entries)

    def __call__(self, service: str, account: str) -> str | None:
        return self._entries.get((service, account))


def _default_runner(argv: list[str]) -> str:
    completed = subprocess.run(argv, capture_output=True, text=True, timeout=10, check=False)
    if completed.returncode != 0:
        return ""
    return completed.stdout.strip()


class SystemKeychain:
    """Read a credential from the real OS keychain, stdlib only.

    macOS uses the `security` command and Linux uses `secret-tool`
    (libsecret, the GNOME and KDE keyring lookup tool). Both are
    looked up by service and account, the same pair a Preset names.
    Windows has no equivalent one-command read in the standard
    install, so it raises with that stated plainly instead of
    pretending. `runner` is injectable for tests: a callable that
    takes an argv list and returns the command output as text.
    The credential itself is returned to the broker only. It is
    never printed, logged, or put in an error message here.
    """

    def __init__(self, platform: str | None = None, runner: Callable | None = None) -> None:
        if platform is None:
            import sys

            platform = sys.platform
        self._platform = platform
        self._runner = runner or _default_runner

    def __call__(self, service: str, account: str) -> str | None:
        if self._platform == "darwin":
            argv = ["security", "find-generic-password", "-s", service, "-a", account, "-w"]
        elif self._platform.startswith("linux"):
            argv = ["secret-tool", "lookup", "service", service, "account", account]
        else:
            raise CredentialBrokerError(
                f"no OS keychain reader for platform {self._platform!r} in this module; "
                "pass a keychain callable instead"
            )
        try:
            value = self._runner(argv)
        except (OSError, subprocess.SubprocessError):
            return None
        value = (value or "").strip()
        return value or None


@dataclass
class BrokerResult:
    """What the agent gets back: a result and a proof, no credential."""

    preset: str
    tool: str
    resource: str
    action: str
    output: str
    log_lines: tuple[str, ...]
    secret_in_agent_context: bool

    @property
    def agent_context(self) -> str:
        """Everything the agent side can see, as one string.

        Tests assert the credential is absent from exactly this.
        """
        return "\n".join([self.preset, self.tool, self.resource, self.output, *self.log_lines])


@dataclass
class CredentialBroker:
    """Run preset tool calls with the credential injected server-side.

    `tools` maps a tool name to the function that does the work. A
    tool function takes the credential as its first argument and the
    call arguments as keywords, and returns text. That first argument
    is the whole design: the credential moves broker to tool, inside
    this process, and the agent only ever sees the return value
    after the redaction scan.
    """

    presets: PresetRegistry
    keychain: Callable[[str, str], str | None]
    tools: dict[str, Callable[..., str]] = field(default_factory=dict)
    log: list[str] = field(default_factory=list)

    def register_tool(self, name: str, fn: Callable[..., str]) -> None:
        self.tools[name] = fn

    def run_preset(self, preset_name: str, **tool_args: str) -> BrokerResult:
        preset = self.presets.get(preset_name)
        for reserved in ("tool", "resource", "action"):
            if reserved in tool_args:
                raise PresetDenied(
                    f"preset {preset_name!r} fixes its {reserved}; a call cannot override it"
                )
        fn = self.tools.get(preset.tool)
        if fn is None:
            raise CredentialBrokerError(f"no tool registered under {preset.tool!r}")
        secret = self.keychain(preset.keychain_service, preset.keychain_account)
        if not secret:
            raise CredentialBrokerError(
                f"keychain has no entry for service {preset.keychain_service!r} "
                f"account {preset.keychain_account!r}"
            )
        lines = [
            f"preset {preset.name}: credential fetched from keychain "
            f"service {preset.keychain_service} (value not shown)",
            f"preset {preset.name}: tool {preset.tool} ran server-side "
            f"for {preset.resource} ({preset.action})",
        ]
        raw_output = str(fn(secret, **tool_args))
        output = redact_text(raw_output, (secret,))
        if output != raw_output:
            lines.append(f"preset {preset.name}: tool output redacted before it reached the agent")
        context_probe = "\n".join([preset.name, preset.tool, preset.resource, output, *lines])
        leaked = contains_secret(context_probe, (secret,))
        lines.append("redaction check: secret in agent context: " + ("yes" if leaked else "no"))
        self.log.extend(lines)
        return BrokerResult(
            preset=preset.name,
            tool=preset.tool,
            resource=preset.resource,
            action=preset.action,
            output=output,
            log_lines=tuple(lines),
            secret_in_agent_context=leaked,
        )
