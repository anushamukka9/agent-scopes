# Credential broker: use a key without seeing it

The pattern in one line: the agent calls a named preset, the broker
fetches the credential from the OS keychain and injects it into the
tool call server-side, and the secret never enters the agent context.

This is the pattern local credential brokers such as MCP-Warden made
popular in late 2026, after too many incidents that started with a
real API key sitting in an agent prompt, a transcript, or a log file.
A secret the agent never sees cannot be talked out of it.

## Run the demo first

```bash
python examples/credential_broker_demo.py
```

The demo uses a dict as a stand-in keychain so it runs anywhere. It
walks through four things, in order:

1. The agent calls the `warehouse-read` preset by name and gets its
   rows back. It named no resource, no keychain entry, and no key.
2. A debug tool echoes its own credential in its output. The broker
   redacts that line before the agent sees it.
3. A preset that does not exist is refused.
4. A call that tries to override the preset target (a different
   resource than the preset fixes) is refused.

Every run prints the line that matters to an operator:

```text
redaction check: secret in agent context: no
```

That line is the proof surface. If you wire this into a real harness,
grep your logs for it. A `yes` there means the design failed for that
call and the output was still redacted, but you want to know.

## How a preset works

A preset is a fixed, human-written entry:

```python
Preset(
    name="warehouse-read",
    tool="warehouse.query",
    resource="warehouse/prod",
    action="read",
    keychain_service="agent-scopes-demo",
    keychain_account="warehouse-prod",
)
```

The preset fixes the tool, the resource, and the action. A call
cannot override any of the three: passing a different resource is
refused with `PresetDenied`, it is never quietly honoured. The
keychain fields are lookup keys, not values. The agent learns the
preset name and the description, nothing about the credential.

## Where the credential lives

`SystemKeychain` reads the real OS keychain with the tools that ship
with the system, stdlib only:

- macOS: `security find-generic-password` by service and account.
- Linux: `secret-tool lookup` (libsecret, the GNOME and KDE keyring
  tool) by service and account.
- Windows: no equivalent one-command read ships with the standard
  install, so `SystemKeychain` raises and says so. Pass any callable
  with the same `(service, account)` shape instead.

`DictKeychain` is the same shape backed by a dict, for tests and
demos. In production the callable is the only thing that changes:
the broker, the presets, and the redaction scan stay the same.

## What the broker does with a call

1. Looks the preset up. Unknown name, no fetch, no tool call.
2. Fetches the credential from the keychain, inside the broker.
3. Calls the tool function with the credential as its first
   argument. That hand-off happens server-side, in this process.
4. Scans the tool output for the credential and redacts any exact
   occurrence before the agent sees a word of it.
5. Writes log lines naming the preset, the keychain service, any
   redaction, and the redaction check outcome. No log line, result
   field, or error message in this module contains the credential.

## Honest limitations

- The broker process holds the credential in memory for one tool
  call, and the tool receives it, because the tool talks to the real
  service. This protects the agent context, the transcript, and the
  logs, not a tool you should not trust.
- Redaction is exact-match. A tool that encodes, reverses, or splits
  the credential before echoing it can slip past the scan. The scan
  is a safety net, not a guarantee about arbitrary tool behaviour.
- Whoever can read the OS keychain as your user can read the
  credential directly. The keychain is the trust boundary here, the
  same as it is for your own shell.
- A preset is only as narrow as the person who wrote it. A preset
  that points at a broad tool with a broad resource is a broad
  credential with extra steps, and the docs will not pretend
  otherwise.

## How this fits the rest of agent-scopes

The broker in `broker.py` answers a different question: may this
agent have a short-lived token for this tool and resource, and what
secret sits behind it at redeem time. This module answers the
context question: how does a tool call use a long-lived credential
without that credential ever entering what the agent can see. The
two compose fine. A preset tool can redeem a scoped lease inside
its server-side call and keep both the lease token and the real
secret out of the agent context.
