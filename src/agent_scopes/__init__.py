"""agent-scopes: short-lived scoped credentials for AI agents.

A tool call gets a credential valid for that tool, that resource, and
five minutes. Then it dies. The agent never holds the long-lived secret.
"""

from agent_scopes.backends import (
    BackendError,
    BackendResult,
    EnvFileBackend,
    InMemoryBackend,
    VaultBackend,
)
from agent_scopes.broker import (
    AgentScopesError,
    AuditEvent,
    Broker,
    Lease,
    LeaseExpired,
    LeaseRevoked,
    PolicyDenied,
    ScopeMismatch,
    UnknownLease,
)
from agent_scopes.credential_broker import (
    BrokerResult,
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
from agent_scopes.intent import (
    AuthorizationDetail,
    IntentDecision,
    IntentDenied,
    IntentIssuer,
    IntentRequest,
)
from agent_scopes.policy import Policy, PolicyError, PolicyRule
from agent_scopes.store import LeaseStore

__version__ = "0.4.0"

__all__ = [
    "AgentScopesError",
    "AuditEvent",
    "AuthorizationDetail",
    "BackendError",
    "BackendResult",
    "Broker",
    "BrokerResult",
    "CredentialBroker",
    "CredentialBrokerError",
    "DictKeychain",
    "EnvFileBackend",
    "InMemoryBackend",
    "IntentDecision",
    "IntentDenied",
    "IntentIssuer",
    "IntentRequest",
    "Lease",
    "LeaseExpired",
    "LeaseRevoked",
    "LeaseStore",
    "Policy",
    "PolicyDenied",
    "PolicyError",
    "PolicyRule",
    "Preset",
    "PresetDenied",
    "PresetRegistry",
    "ScopeMismatch",
    "SystemKeychain",
    "UnknownLease",
    "UnknownPreset",
    "VaultBackend",
    "contains_secret",
    "redact_text",
]
