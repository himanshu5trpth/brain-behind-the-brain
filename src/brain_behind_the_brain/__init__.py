"""Brain Behind the Brain (`brainwatch`) — neurosymbolic capability bouncer and runtime audit monitor."""

from .engine import AuditDossier, BrainWatchEngine, ExecutionOutcome, ReceiptOutcome, run_demo_scenario
from .policy import (
    ActionIntent,
    CapabilityPolicy,
    CapabilityRule,
    CapabilityToken,
    ContainmentResult,
    PolicyDecision,
    PolicyMode,
    PrivilegeLevel,
    check_path_containment,
    sha256_bytes,
)
from .mcp_proxy import BrainWatchMCPProxy
from .storage import AuditEvent, AuditStore, CircuitBreakerState

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "ActionIntent",
    "AuditDossier",
    "AuditEvent",
    "AuditStore",
    "BrainWatchEngine",
    "BrainWatchMCPProxy",
    "CapabilityPolicy",
    "CapabilityRule",
    "CapabilityToken",
    "CircuitBreakerState",
    "ContainmentResult",
    "ExecutionOutcome",
    "PolicyDecision",
    "PolicyMode",
    "PrivilegeLevel",
    "ReceiptOutcome",
    "check_path_containment",
    "run_demo_scenario",
    "sha256_bytes",
]
