"""Headless transactional execution coordinator and hash-chained audit ledger.

Wraps every agent command or workspace callable inside the formal pipeline:
``begin_tx() -> intercept_policy() -> snapshot_preimage() -> execute() -> verify() -> commit() | rollback()``
"""

from __future__ import annotations

import hashlib
import inspect
import json
import os
import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

from transactional_sandbox.policy import (
    CommandPolicy,
    PolicyConfig,
    PolicyVerdict,
    RiskTier,
    tokenize_shell_command,
)
from transactional_sandbox.snapshot import (
    SnapshotEngine,
    SnapshotManifest,
    WorkspaceDiff,
)

GENESIS_HASH = "0" * 64


class TxOutcome(str, Enum):
    """Terminal state of a sandbox transaction."""

    COMMITTED = "COMMITTED"
    ROLLED_BACK = "ROLLED_BACK"
    DENIED = "DENIED"


@dataclass(frozen=True)
class ExecutionOutput:
    """Captured output and status from subprocess or in-process execution."""

    exit_code: int
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    exception: str | None = None
    return_value: Any = None


VerifierCallback = Callable[..., bool | tuple[bool, str]]


@dataclass
class TransactionContext:
    """Mutable lifecycle state threaded across explicit transaction stages."""

    tx_seq: int
    tx_id: str
    action: str | Sequence[str] | Callable[[Path], Any]
    command_display: str
    started_at_utc: str
    started_perf_ns: int
    target_paths: tuple[str | Path, ...] = ()
    policy_verdict: PolicyVerdict | None = None
    pre_manifest: SnapshotManifest | None = None
    post_manifest: SnapshotManifest | None = None
    execution: ExecutionOutput | None = None
    verification_passed: bool | None = None
    failure_reason: str | None = None
    diff: WorkspaceDiff | None = None
    finalized: bool = False
    latencies_ms: dict[str, float] = field(
        default_factory=lambda: {
            "policy_ms": 0.0,
            "snapshot_ms": 0.0,
            "execute_ms": 0.0,
            "verify_ms": 0.0,
            "finalize_ms": 0.0,
            "total_ms": 0.0,
        }
    )


@dataclass(frozen=True)
class AuditRecord:
    """Immutable, JSON-serializable, hash-chained transaction ledger entry."""

    tx_seq: int
    tx_id: str
    timestamp_utc: str
    command: str
    policy_tier: str
    policy_reasons: tuple[dict[str, str], ...]
    outcome: str
    exit_code: int | None
    timed_out: bool
    verification_passed: bool | None
    failure_reason: str | None
    affected_paths: tuple[str, ...]
    diff_summary: dict[str, list[str]]
    content_digests: dict[str, dict[str, str | None]]
    pre_tree_hash: str | None
    post_tree_hash: str | None
    latency_ms: dict[str, float]
    prev_hash: str
    record_hash: str

    def payload_without_hash(self) -> dict[str, Any]:
        return {
            "tx_seq": self.tx_seq,
            "tx_id": self.tx_id,
            "timestamp_utc": self.timestamp_utc,
            "command": self.command,
            "policy_tier": self.policy_tier,
            "policy_reasons": list(self.policy_reasons),
            "outcome": self.outcome,
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "verification_passed": self.verification_passed,
            "failure_reason": self.failure_reason,
            "affected_paths": list(self.affected_paths),
            "diff_summary": self.diff_summary,
            "content_digests": self.content_digests,
            "pre_tree_hash": self.pre_tree_hash,
            "post_tree_hash": self.post_tree_hash,
            "latency_ms": self.latency_ms,
            "prev_hash": self.prev_hash,
        }

    def to_dict(self) -> dict[str, Any]:
        data = self.payload_without_hash()
        data["record_hash"] = self.record_hash
        return data

    @staticmethod
    def compute_hash(payload: Mapping[str, Any]) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditLedger:
    """Append-only, hash-chained transaction audit log with tamper verification."""

    def __init__(self, ledger_path: Path | None = None) -> None:
        self._records: list[AuditRecord] = []
        self._ledger_path = ledger_path.resolve() if ledger_path is not None else None
        if self._ledger_path is not None:
            self._ledger_path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def records(self) -> tuple[AuditRecord, ...]:
        return tuple(self._records)

    @property
    def head_hash(self) -> str:
        return self._records[-1].record_hash if self._records else GENESIS_HASH

    def __len__(self) -> int:
        return len(self._records)

    def append(
        self,
        *,
        tx: TransactionContext,
        outcome: TxOutcome,
        pre_tree_hash: str | None = None,
        post_tree_hash: str | None = None,
    ) -> AuditRecord:
        verdict = tx.policy_verdict
        if verdict is None:
            raise RuntimeError("Cannot record audit entry without policy verdict")

        diff = tx.diff
        empty_summary: dict[str, list[str]] = {
            "created_files": [],
            "modified_files": [],
            "deleted_files": [],
            "created_dirs": [],
            "deleted_dirs": [],
        }

        effective_pre_hash = (
            pre_tree_hash
            if pre_tree_hash is not None
            else (tx.pre_manifest.tree_hash if tx.pre_manifest is not None else None)
        )

        prev_hash = self.head_hash
        draft_payload: dict[str, Any] = {
            "tx_seq": tx.tx_seq,
            "tx_id": tx.tx_id,
            "timestamp_utc": tx.started_at_utc,
            "command": tx.command_display,
            "policy_tier": verdict.tier.value,
            "policy_reasons": [r.to_dict() for r in verdict.reasons],
            "outcome": outcome.value,
            "exit_code": tx.execution.exit_code if tx.execution is not None else None,
            "timed_out": tx.execution.timed_out if tx.execution is not None else False,
            "verification_passed": tx.verification_passed,
            "failure_reason": tx.failure_reason,
            "affected_paths": list(diff.affected_paths) if diff is not None else [],
            "diff_summary": diff.summary_dict() if diff is not None else empty_summary,
            "content_digests": dict(diff.content_digests) if diff is not None else {},
            "pre_tree_hash": effective_pre_hash,
            "post_tree_hash": post_tree_hash,
            "latency_ms": dict(tx.latencies_ms),
            "prev_hash": prev_hash,
        }
        rec_hash = AuditRecord.compute_hash(draft_payload)
        record = AuditRecord(
            tx_seq=tx.tx_seq,
            tx_id=tx.tx_id,
            timestamp_utc=tx.started_at_utc,
            command=tx.command_display,
            policy_tier=verdict.tier.value,
            policy_reasons=tuple(r.to_dict() for r in verdict.reasons),
            outcome=outcome.value,
            exit_code=draft_payload["exit_code"],
            timed_out=draft_payload["timed_out"],
            verification_passed=tx.verification_passed,
            failure_reason=tx.failure_reason,
            affected_paths=tuple(draft_payload["affected_paths"]),
            diff_summary=draft_payload["diff_summary"],
            content_digests=draft_payload["content_digests"],
            pre_tree_hash=draft_payload["pre_tree_hash"],
            post_tree_hash=post_tree_hash,
            latency_ms=draft_payload["latency_ms"],
            prev_hash=prev_hash,
            record_hash=rec_hash,
        )
        self._records.append(record)

        if self._ledger_path is not None:
            with self._ledger_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record.to_dict(), sort_keys=True) + "\n")

        return record

    def verify_chain(self) -> bool:
        """Verify monotonic sequence numbers and SHA-256 hash chain integrity."""
        expected_prev = GENESIS_HASH
        for idx, rec in enumerate(self._records, start=1):
            if rec.tx_seq != idx:
                return False
            if rec.prev_hash != expected_prev:
                return False
            recomputed = AuditRecord.compute_hash(rec.payload_without_hash())
            if rec.record_hash != recomputed:
                return False
            expected_prev = rec.record_hash
        return True

    def to_list(self) -> list[dict[str, Any]]:
        return [r.to_dict() for r in self._records]

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(self.to_list(), indent=indent, sort_keys=False)


@dataclass(frozen=True)
class TransactionResult:
    """Result returned by a completed ``TransactionalSandbox`` transaction."""

    tx_id: str
    outcome: TxOutcome
    policy_verdict: PolicyVerdict
    execution: ExecutionOutput | None
    diff: WorkspaceDiff | None
    audit_record: AuditRecord
    pre_tree_hash: str | None
    post_tree_hash: str | None

    @property
    def committed(self) -> bool:
        return self.outcome == TxOutcome.COMMITTED

    @property
    def rolled_back(self) -> bool:
        return self.outcome == TxOutcome.ROLLED_BACK

    @property
    def denied(self) -> bool:
        return self.outcome == TxOutcome.DENIED


def _format_action_display(action: str | Sequence[str] | Callable[..., Any]) -> str:
    if callable(action):
        name = getattr(action, "__qualname__", getattr(action, "__name__", "callable"))
        return f"<callable:{name}>"
    if isinstance(action, str):
        return action.strip()
    return " ".join(
        f'"{tok}"' if (" " in str(tok) or "\t" in str(tok)) else str(tok)
        for tok in action
    )


def _decode_stream(data: str | bytes | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


class TransactionalSandbox:
    """Headless transactional execution sandbox pairing command interception with CoW rollback."""

    def __init__(
        self,
        workspace_root: Path | str,
        *,
        policy: CommandPolicy | None = None,
        policy_config: PolicyConfig | None = None,
        store_dir: Path | str | None = None,
        ledger_path: Path | str | None = None,
        default_timeout: float = 30.0,
    ) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self.workspace_root.mkdir(parents=True, exist_ok=True)

        self.policy = policy or CommandPolicy(policy_config)
        resolved_store = Path(store_dir).resolve() if store_dir is not None else None
        self.snapshots = SnapshotEngine(self.workspace_root, store_dir=resolved_store)
        resolved_ledger = Path(ledger_path).resolve() if ledger_path is not None else None
        self.ledger = AuditLedger(ledger_path=resolved_ledger)
        self.default_timeout = default_timeout
        self._tx_counter = 0

    @property
    def store(self):
        return self.snapshots.store

    def close(self) -> None:
        """Release temporary snapshot storage resources."""
        self.snapshots.close()

    def __enter__(self) -> TransactionalSandbox:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Formal transactional lifecycle stages
    # ------------------------------------------------------------------

    def begin_tx(
        self,
        action: str | Sequence[str] | Callable[[Path], Any],
        *,
        target_paths: Sequence[str | Path] | None = None,
    ) -> TransactionContext:
        """Stage 1: Open a monotonically numbered transaction context."""
        self._tx_counter += 1
        seq = self._tx_counter
        now_utc = datetime.now(timezone.utc).isoformat()
        return TransactionContext(
            tx_seq=seq,
            tx_id=f"tx-{seq:06d}",
            action=action,
            command_display=_format_action_display(action),
            started_at_utc=now_utc,
            started_perf_ns=time.perf_counter_ns(),
            target_paths=tuple(target_paths) if target_paths else (),
        )

    def intercept_policy(self, tx: TransactionContext) -> PolicyVerdict:
        """Stage 2: Run deterministic command and path interception classifier."""
        t0 = time.perf_counter_ns()
        verdict = self.policy.evaluate(
            tx.action,
            self.workspace_root,
            target_paths=tx.target_paths or None,
        )
        tx.policy_verdict = verdict
        tx.latencies_ms["policy_ms"] = round((time.perf_counter_ns() - t0) / 1_000_000.0, 4)
        return verdict

    def snapshot_preimage(self, tx: TransactionContext) -> SnapshotManifest:
        """Stage 3: Capture SHA-256 content-addressed pre-image snapshot."""
        if tx.policy_verdict is not None and not tx.policy_verdict.allowed:
            raise PermissionError(
                f"Transaction {tx.tx_id} denied by policy; pre-image snapshot blocked"
            )
        t0 = time.perf_counter_ns()
        manifest = self.snapshots.capture(
            tx.tx_id,
            target_paths=tx.target_paths or None,
            persist_blobs=True,
        )
        tx.pre_manifest = manifest
        tx.latencies_ms["snapshot_ms"] = round((time.perf_counter_ns() - t0) / 1_000_000.0, 4)
        return manifest

    def execute(
        self,
        tx: TransactionContext,
        *,
        timeout: float | None = None,
        env: Mapping[str, str] | None = None,
        shell: bool | None = None,
    ) -> ExecutionOutput:
        """Stage 4: Execute command or callable headlessly inside ``workspace_root``."""
        if tx.policy_verdict is None:
            raise RuntimeError("intercept_policy() must run before execute()")
        if not tx.policy_verdict.allowed:
            raise PermissionError(f"Transaction {tx.tx_id} was denied by policy")
        if tx.pre_manifest is None:
            raise RuntimeError("snapshot_preimage() must run before execute()")

        effective_timeout = self.default_timeout if timeout is None else timeout
        t0 = time.perf_counter_ns()

        if callable(tx.action):
            output = self._execute_callable(tx.action)
        else:
            output = self._execute_subprocess(
                tx.action,
                timeout=effective_timeout,
                env=env,
                shell=shell,
            )

        tx.execution = output
        tx.latencies_ms["execute_ms"] = round((time.perf_counter_ns() - t0) / 1_000_000.0, 4)
        return output

    def verify(
        self,
        tx: TransactionContext,
        *,
        verifier: VerifierCallback | None = None,
    ) -> tuple[bool, str | None]:
        """Stage 5: Validate exit status, containment invariants, and post-condition callback."""
        if tx.execution is None:
            raise RuntimeError("execute() must run before verify()")

        t0 = time.perf_counter_ns()
        exec_out = tx.execution
        ok = True
        reason: str | None = None

        if exec_out.timed_out:
            ok = False
            reason = "Execution timed out"
        elif exec_out.exception is not None:
            ok = False
            reason = f"Execution raised exception: {exec_out.exception}"
        elif exec_out.exit_code != 0:
            ok = False
            reason = f"Non-zero exit code: {exec_out.exit_code}"

        # Defense-in-depth containment check: ensure no symlinks escaping workspace_root exist
        if ok:
            escaped_link = self._find_escaping_symlink()
            if escaped_link is not None:
                ok = False
                reason = f"Post-execution symlink escape detected at '{escaped_link}'"

        # Optional user-supplied post-condition verifier
        if ok and verifier is not None:
            ok, reason = self._invoke_verifier(verifier, exec_out)

        tx.verification_passed = ok
        tx.failure_reason = reason
        tx.latencies_ms["verify_ms"] = round((time.perf_counter_ns() - t0) / 1_000_000.0, 4)
        return ok, reason

    def commit(self, tx: TransactionContext) -> TransactionResult:
        """Stage 6a: Commit delta manifest and append COMMITTED audit entry."""
        if tx.finalized:
            raise RuntimeError(f"Transaction {tx.tx_id} is already finalized")
        if tx.pre_manifest is None:
            raise RuntimeError("Cannot commit transaction without pre_manifest")
        if tx.verification_passed is False:
            raise RuntimeError("Cannot commit transaction that failed verification")

        t0 = time.perf_counter_ns()
        post_manifest, delta = self.snapshots.commit(tx.pre_manifest)
        tx.post_manifest = post_manifest
        tx.diff = delta
        tx.finalized = True

        now_ns = time.perf_counter_ns()
        tx.latencies_ms["finalize_ms"] = round((now_ns - t0) / 1_000_000.0, 4)
        tx.latencies_ms["total_ms"] = round((now_ns - tx.started_perf_ns) / 1_000_000.0, 4)

        record = self.ledger.append(
            tx=tx,
            outcome=TxOutcome.COMMITTED,
            post_tree_hash=post_manifest.tree_hash,
        )
        return TransactionResult(
            tx_id=tx.tx_id,
            outcome=TxOutcome.COMMITTED,
            policy_verdict=tx.policy_verdict,  # type: ignore[arg-type]
            execution=tx.execution,
            diff=delta,
            audit_record=record,
            pre_tree_hash=tx.pre_manifest.tree_hash,
            post_tree_hash=post_manifest.tree_hash,
        )

    def rollback(
        self,
        tx: TransactionContext,
        *,
        reason: str | None = None,
    ) -> TransactionResult:
        """Stage 6b: Atomically restore pre-image workspace state and record ROLLED_BACK."""
        if tx.finalized:
            raise RuntimeError(f"Transaction {tx.tx_id} is already finalized")
        if tx.pre_manifest is None:
            raise RuntimeError("Cannot roll back transaction without pre_manifest")

        if reason is not None:
            tx.failure_reason = reason
        elif tx.failure_reason is None:
            tx.failure_reason = "Explicit rollback requested"

        t0 = time.perf_counter_ns()
        aborted_diff = self.snapshots.rollback(tx.pre_manifest)
        tx.diff = aborted_diff
        tx.post_manifest = tx.pre_manifest
        tx.finalized = True

        now_ns = time.perf_counter_ns()
        tx.latencies_ms["finalize_ms"] = round((now_ns - t0) / 1_000_000.0, 4)
        tx.latencies_ms["total_ms"] = round((now_ns - tx.started_perf_ns) / 1_000_000.0, 4)

        record = self.ledger.append(
            tx=tx,
            outcome=TxOutcome.ROLLED_BACK,
            post_tree_hash=tx.pre_manifest.tree_hash,
        )
        return TransactionResult(
            tx_id=tx.tx_id,
            outcome=TxOutcome.ROLLED_BACK,
            policy_verdict=tx.policy_verdict,  # type: ignore[arg-type]
            execution=tx.execution,
            diff=aborted_diff,
            audit_record=record,
            pre_tree_hash=tx.pre_manifest.tree_hash,
            post_tree_hash=tx.pre_manifest.tree_hash,
        )

    def _deny(self, tx: TransactionContext) -> TransactionResult:
        """Finalize a policy-blocked transaction without touching the workspace."""
        verdict = tx.policy_verdict
        if verdict is None or verdict.tier != RiskTier.DENY:
            raise RuntimeError("_deny() requires a DENY policy verdict")

        tx.failure_reason = "; ".join(f"[{r.rule_id}] {r.reason}" for r in verdict.reasons)
        tx.finalized = True
        now_ns = time.perf_counter_ns()
        tx.latencies_ms["total_ms"] = round((now_ns - tx.started_perf_ns) / 1_000_000.0, 4)

        current_hash = (
            self.snapshots.last_committed.tree_hash
            if self.snapshots.last_committed is not None
            else None
        )
        record = self.ledger.append(
            tx=tx,
            outcome=TxOutcome.DENIED,
            pre_tree_hash=current_hash,
            post_tree_hash=current_hash,
        )
        return TransactionResult(
            tx_id=tx.tx_id,
            outcome=TxOutcome.DENIED,
            policy_verdict=verdict,
            execution=None,
            diff=None,
            audit_record=record,
            pre_tree_hash=current_hash,
            post_tree_hash=current_hash,
        )

    # ------------------------------------------------------------------
    # High-level single-call transactional runner
    # ------------------------------------------------------------------

    def run(
        self,
        action: str | Sequence[str] | Callable[[Path], Any],
        *,
        verifier: VerifierCallback | None = None,
        timeout: float | None = None,
        target_paths: Sequence[str | Path] | None = None,
        env: Mapping[str, str] | None = None,
        shell: bool | None = None,
    ) -> TransactionResult:
        """Execute ``action`` inside the full transactional interception & rollback wrapper."""
        tx = self.begin_tx(action, target_paths=target_paths)
        verdict = self.intercept_policy(tx)
        if not verdict.allowed:
            return self._deny(tx)

        self.snapshot_preimage(tx)
        self.execute(tx, timeout=timeout, env=env, shell=shell)
        passed, reason = self.verify(tx, verifier=verifier)
        if passed:
            return self.commit(tx)
        return self.rollback(tx, reason=reason)

    # ------------------------------------------------------------------
    # Internal execution and verification helpers
    # ------------------------------------------------------------------

    def _execute_callable(self, fn: Callable[[Path], Any]) -> ExecutionOutput:
        try:
            result = fn(self.workspace_root)
        except Exception as exc:  # noqa: BLE001
            return ExecutionOutput(
                exit_code=1,
                stderr=f"{type(exc).__name__}: {exc}",
                exception=f"{type(exc).__name__}: {exc}",
            )

        if isinstance(result, bool) and not result:
            return ExecutionOutput(
                exit_code=1,
                stderr="Callable returned False",
                return_value=result,
            )
        return ExecutionOutput(exit_code=0, return_value=result)

    def _execute_subprocess(
        self,
        command: str | Sequence[str],
        *,
        timeout: float,
        env: Mapping[str, str] | None,
        shell: bool | None,
    ) -> ExecutionOutput:
        exec_env = os.environ.copy()
        if env:
            exec_env.update(env)

        use_shell: bool
        popen_cmd: str | list[str]

        if isinstance(command, str):
            tokens, _ = tokenize_shell_command(command)
            has_shell_syntax = any(t.kind in {"OP", "REDIRECT"} for t in tokens)
            use_shell = bool(shell) if shell is not None else has_shell_syntax
            if use_shell:
                popen_cmd = command
            else:
                popen_cmd = [t.value for t in tokens if t.kind == "WORD"]
        else:
            use_shell = False
            popen_cmd = [str(part) for part in command]

        try:
            completed = self._run_popen(
                popen_cmd,
                use_shell=use_shell,
                timeout=timeout,
                exec_env=exec_env,
                fallback_raw=command if isinstance(command, str) else None,
                explicit_shell=shell,
            )
            return ExecutionOutput(
                exit_code=completed.returncode,
                stdout=completed.stdout or "",
                stderr=completed.stderr or "",
            )
        except subprocess.TimeoutExpired as exc:
            return ExecutionOutput(
                exit_code=-1,
                stdout=_decode_stream(exc.stdout),
                stderr=_decode_stream(exc.stderr),
                timed_out=True,
            )
        except Exception as exc:  # noqa: BLE001
            return ExecutionOutput(
                exit_code=127,
                stderr=f"{type(exc).__name__}: {exc}",
                exception=f"{type(exc).__name__}: {exc}",
            )

    def _run_popen(
        self,
        popen_cmd: str | list[str],
        *,
        use_shell: bool,
        timeout: float,
        exec_env: dict[str, str],
        fallback_raw: str | None,
        explicit_shell: bool | None,
    ) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                popen_cmd,
                cwd=self.workspace_root,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                env=exec_env,
                shell=use_shell,
                stdin=subprocess.DEVNULL,
                check=False,
            )
        except FileNotFoundError:
            # On Windows, built-in commands such as `echo` or `dir` require cmd.exe
            if (
                os.name == "nt"
                and not use_shell
                and explicit_shell is None
                and fallback_raw is not None
            ):
                return subprocess.run(
                    fallback_raw,
                    cwd=self.workspace_root,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout,
                    env=exec_env,
                    shell=True,
                    stdin=subprocess.DEVNULL,
                    check=False,
                )
            raise

    def _invoke_verifier(
        self,
        verifier: VerifierCallback,
        exec_out: ExecutionOutput,
    ) -> tuple[bool, str | None]:
        try:
            sig = inspect.signature(verifier)
            positional = [
                p
                for p in sig.parameters.values()
                if p.kind
                in (
                    inspect.Parameter.POSITIONAL_ONLY,
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                )
            ]
            has_varargs = any(
                p.kind == inspect.Parameter.VAR_POSITIONAL
                for p in sig.parameters.values()
            )
            if has_varargs or len(positional) >= 2:
                raw = verifier(self.workspace_root, exec_out)
            else:
                raw = verifier(self.workspace_root)
        except Exception as exc:  # noqa: BLE001
            return False, f"Post-condition verifier raised {type(exc).__name__}: {exc}"

        if isinstance(raw, tuple) and len(raw) == 2:
            passed = bool(raw[0])
            msg = None if passed else (str(raw[1]) if raw[1] else "Post-condition check failed")
            return passed, msg

        passed = bool(raw)
        return passed, (None if passed else "Post-condition verifier returned False")

    def _find_escaping_symlink(self) -> str | None:
        """Scan workspace for any symlink resolving outside ``workspace_root``."""
        for current_root, dirnames, filenames in os.walk(
            self.workspace_root, topdown=True, followlinks=False
        ):
            cur = Path(current_root)
            if self.snapshots._is_internal_store_path(cur):
                dirnames[:] = []
                continue
            for name in [*dirnames, *filenames]:
                candidate = cur / name
                if candidate.is_symlink():
                    try:
                        resolved = candidate.resolve()
                        resolved.relative_to(self.workspace_root)
                    except (ValueError, OSError):
                        return candidate.relative_to(self.workspace_root).as_posix()
        return None
