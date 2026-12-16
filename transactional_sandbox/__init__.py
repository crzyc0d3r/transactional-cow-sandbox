"""Transactional Command Interception and Rollback Sandbox for Agents."""

from transactional_sandbox.policy import (
    CommandPolicy,
    PolicyConfig,
    PolicyVerdict,
    RiskTier,
    RuleMatch,
)
from transactional_sandbox.runner import (
    AuditLedger,
    AuditRecord,
    ExecutionOutput,
    TransactionalSandbox,
    TransactionContext,
    TransactionResult,
    TxOutcome,
)
from transactional_sandbox.snapshot import (
    ContentAddressedBlobStore,
    FileEntry,
    RollbackIntegrityError,
    SnapshotEngine,
    SnapshotManifest,
    WorkspaceDiff,
)

__all__ = [
    "AuditLedger",
    "AuditRecord",
    "CommandPolicy",
    "ContentAddressedBlobStore",
    "ExecutionOutput",
    "FileEntry",
    "PolicyConfig",
    "PolicyVerdict",
    "RiskTier",
    "RollbackIntegrityError",
    "RuleMatch",
    "SnapshotEngine",
    "SnapshotManifest",
    "TransactionContext",
    "TransactionResult",
    "TransactionalSandbox",
    "TxOutcome",
    "WorkspaceDiff",
]

__version__ = "0.1.0"
