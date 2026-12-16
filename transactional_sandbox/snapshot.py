"""Content-addressed (SHA-256) incremental pre-image copy-on-write snapshot engine.

Provides deduplicated immutable blob storage, deterministic workspace Merkle
manifests, structural workspace diffs, and verified byte-exact atomic rollback
across created, modified, and deleted files and nested directories.
"""

from __future__ import annotations

import atexit
import hashlib
import os
import shutil
import stat
import sys
import tempfile
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_CHUNK_SIZE = 65536


class RollbackIntegrityError(RuntimeError):
    """Raised when post-rollback workspace state fails Merkle hash verification."""


@dataclass(frozen=True)
class FileEntry:
    """Metadata and content digest for a single tracked file in a snapshot."""

    rel_path: str
    sha256: str
    size: int
    mode: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "rel_path": self.rel_path,
            "sha256": self.sha256,
            "size": self.size,
            "mode": self.mode,
        }


@dataclass(frozen=True)
class SnapshotManifest:
    """Immutable pre-image or post-image workspace state manifest."""

    snapshot_id: str
    tx_id: str
    created_at_ns: int
    files: dict[str, FileEntry]
    directories: frozenset[str]
    tree_hash: str
    scoped_paths: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "snapshot_id": self.snapshot_id,
            "tx_id": self.tx_id,
            "created_at_ns": self.created_at_ns,
            "tree_hash": self.tree_hash,
            "directories": sorted(self.directories),
            "files": {k: v.to_dict() for k, v in sorted(self.files.items())},
            "scoped_paths": list(self.scoped_paths),
        }


@dataclass(frozen=True)
class WorkspaceDiff:
    """Structural and content-addressed delta between two workspace manifests."""

    created_files: tuple[str, ...]
    modified_files: tuple[str, ...]
    deleted_files: tuple[str, ...]
    created_dirs: tuple[str, ...]
    deleted_dirs: tuple[str, ...]
    content_digests: dict[str, dict[str, str | None]]

    @property
    def is_clean(self) -> bool:
        return not (
            self.created_files
            or self.modified_files
            or self.deleted_files
            or self.created_dirs
            or self.deleted_dirs
        )

    @property
    def affected_paths(self) -> tuple[str, ...]:
        ordered = list(
            dict.fromkeys(
                [
                    *self.created_files,
                    *self.modified_files,
                    *self.deleted_files,
                    *self.created_dirs,
                    *self.deleted_dirs,
                ]
            )
        )
        return tuple(sorted(ordered))

    def summary_dict(self) -> dict[str, list[str]]:
        return {
            "created_files": list(self.created_files),
            "modified_files": list(self.modified_files),
            "deleted_files": list(self.deleted_files),
            "created_dirs": list(self.created_dirs),
            "deleted_dirs": list(self.deleted_dirs),
        }


def _clear_readonly_and_retry(func: Callable[..., Any], path: str, _: Any) -> None:
    """Handle read-only files during tree cleanup on Windows and POSIX."""
    os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
    func(path)


def _rmtree_force(target: Path) -> None:
    """Remove a directory tree across Python versions cleanly handling read-only bits."""
    if sys.version_info >= (3, 12):
        shutil.rmtree(target, onexc=_clear_readonly_and_retry)
    else:  # pragma: no cover
        shutil.rmtree(target, onerror=_clear_readonly_and_retry)


def _unlink_force(target: Path) -> None:
    """Unlink a file or symlink even if marked read-only on Windows."""
    try:
        target.unlink()
    except PermissionError:
        os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
        target.unlink()


def hash_file_sha256(path: Path) -> tuple[str, int]:
    """Stream-compute ``(sha256_hex, byte_length)`` for ``path``."""
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(_CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
            total += len(chunk)
    return digest.hexdigest(), total


class ContentAddressedBlobStore:
    """Deduplicated SHA-256 content-addressed immutable blob store."""

    def __init__(self, store_dir: Path) -> None:
        self.store_dir = store_dir.resolve()
        self.blobs_dir = self.store_dir / "blobs"
        self.tmp_dir = self.store_dir / "tmp"
        self.blobs_dir.mkdir(parents=True, exist_ok=True)
        self.tmp_dir.mkdir(parents=True, exist_ok=True)

    def blob_path(self, sha256: str) -> Path:
        if len(sha256) != 64:
            raise ValueError(f"Invalid SHA-256 digest: {sha256!r}")
        return self.blobs_dir / sha256[:2] / sha256[2:]

    def has_blob(self, sha256: str) -> bool:
        return self.blob_path(sha256).is_file()

    def put_bytes(self, data: bytes) -> str:
        """Store raw bytes by SHA-256 digest if not already present."""
        sha256 = hashlib.sha256(data).hexdigest()
        dest = self.blob_path(sha256)
        if dest.is_file():
            return sha256

        dest.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=self.tmp_dir, prefix="blob_")
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            os.replace(tmp_path, dest)
        except Exception:
            if tmp_path.exists():
                _unlink_force(tmp_path)
            raise
        return sha256

    def put_file(self, source: Path) -> tuple[str, int]:
        """Hash ``source`` and store its content once (copy-on-write deduplicated)."""
        sha256, size = hash_file_sha256(source)
        dest = self.blob_path(sha256)
        if dest.is_file():
            return sha256, size

        dest.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=self.tmp_dir, prefix="blob_")
        tmp_path = Path(tmp_name)
        try:
            os.close(fd)
            shutil.copyfile(source, tmp_path)
            os.replace(tmp_path, dest)
        except Exception:
            if tmp_path.exists():
                _unlink_force(tmp_path)
            raise
        return sha256, size

    def read_bytes(self, sha256: str) -> bytes:
        path = self.blob_path(sha256)
        if not path.is_file():
            raise FileNotFoundError(f"Missing blob for digest {sha256}")
        return path.read_bytes()

    def restore_to(self, sha256: str, dest: Path, *, mode: int | None = None) -> None:
        """Atomically materialize ``sha256`` blob at ``dest`` via sibling temp rename."""
        blob = self.blob_path(sha256)
        if not blob.is_file():
            raise FileNotFoundError(f"Cannot restore missing blob {sha256} -> {dest}")

        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists() and os.name == "nt":
            # Ensure target is writable on Windows prior to os.replace overwrite
            try:
                os.chmod(dest, stat.S_IWRITE | stat.S_IREAD)
            except OSError:
                pass

        fd, tmp_name = tempfile.mkstemp(dir=dest.parent, prefix=".tx_restore_")
        tmp_path = Path(tmp_name)
        try:
            os.close(fd)
            shutil.copyfile(blob, tmp_path)
            if mode is not None:
                try:
                    os.chmod(tmp_path, stat.S_IMODE(mode))
                except OSError:
                    pass
            os.replace(tmp_path, dest)
        except Exception:
            if tmp_path.exists():
                _unlink_force(tmp_path)
            raise

    def blob_count(self) -> int:
        """Return total number of unique content-addressed blobs stored on disk."""
        count = 0
        if not self.blobs_dir.exists():
            return 0
        for shard in self.blobs_dir.iterdir():
            if shard.is_dir():
                count += sum(1 for p in shard.iterdir() if p.is_file())
        return count

    def total_blob_bytes(self) -> int:
        """Return cumulative bytes across all unique stored blobs."""
        total = 0
        if not self.blobs_dir.exists():
            return 0
        for shard in self.blobs_dir.iterdir():
            if shard.is_dir():
                for p in shard.iterdir():
                    if p.is_file():
                        total += p.stat().st_size
        return total


class SnapshotEngine:
    """Copy-on-write pre-image workspace snapshotter and atomic rollback engine."""

    def __init__(
        self,
        workspace_root: Path,
        *,
        store_dir: Path | None = None,
    ) -> None:
        self.workspace_root = workspace_root.resolve()
        self.workspace_root.mkdir(parents=True, exist_ok=True)

        if store_dir is None:
            raw_tmp = Path(tempfile.mkdtemp(prefix="tx_cow_store_")).resolve()
            self._owns_store_dir = True
            self._store_dir = raw_tmp
            atexit.register(_cleanup_temp_store, raw_tmp)
        else:
            self._owns_store_dir = False
            self._store_dir = store_dir.resolve()

        self.store = ContentAddressedBlobStore(self._store_dir)
        self._snapshot_seq = 0
        self._last_committed: SnapshotManifest | None = None

    @property
    def store_dir(self) -> Path:
        return self._store_dir

    @property
    def last_committed(self) -> SnapshotManifest | None:
        return self._last_committed

    def close(self) -> None:
        """Release temporary blob store directory when owned by this engine."""
        if self._owns_store_dir and self._store_dir.exists():
            _rmtree_force(self._store_dir)

    def _is_internal_store_path(self, candidate: Path) -> bool:
        """Return True if ``candidate`` lies inside ``store_dir`` (when co-located)."""
        try:
            candidate.resolve().relative_to(self._store_dir)
            return True
        except ValueError:
            return False

    def _normalize_scoped_paths(
        self, target_paths: Sequence[str | Path] | None
    ) -> tuple[str, ...]:
        if not target_paths:
            return ()
        scoped: list[str] = []
        for tp in target_paths:
            p = Path(tp)
            resolved = p.resolve() if p.is_absolute() else (self.workspace_root / p).resolve()
            rel = resolved.relative_to(self.workspace_root).as_posix()
            scoped.append("" if rel == "." else rel)
        return tuple(dict.fromkeys(scoped))

    def capture(
        self,
        tx_id: str,
        *,
        target_paths: Sequence[str | Path] | None = None,
        persist_blobs: bool = True,
    ) -> SnapshotManifest:
        """Capture an immutable content-addressed manifest of ``workspace_root``."""
        self._snapshot_seq += 1
        snap_id = f"snap-{self._snapshot_seq:06d}"
        scoped = self._normalize_scoped_paths(target_paths)

        files: dict[str, FileEntry] = {}
        directories: set[str] = set()

        for current_root, dirnames, filenames in os.walk(
            self.workspace_root, topdown=True, followlinks=False
        ):
            cur_path = Path(current_root)
            if self._is_internal_store_path(cur_path):
                dirnames[:] = []
                continue

            # Deterministic traversal order and pruning of internal store directory
            kept_dirs: list[str] = []
            for dname in sorted(dirnames):
                dpath = cur_path / dname
                if self._is_internal_store_path(dpath):
                    continue
                rel_dir = dpath.relative_to(self.workspace_root).as_posix()
                if dpath.is_symlink():
                    # Symlinks to directories are not descended into
                    continue
                directories.add(rel_dir)
                kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                fpath = cur_path / fname
                if self._is_internal_store_path(fpath):
                    continue
                if fpath.is_symlink() or not fpath.is_file():
                    continue
                rel_file = fpath.relative_to(self.workspace_root).as_posix()
                st = fpath.stat()
                if persist_blobs:
                    sha256, size = self.store.put_file(fpath)
                else:
                    sha256, size = hash_file_sha256(fpath)
                files[rel_file] = FileEntry(
                    rel_path=rel_file,
                    sha256=sha256,
                    size=size,
                    mode=stat.S_IMODE(st.st_mode),
                )

        tree_hash = self._compute_tree_hash(directories, files)
        return SnapshotManifest(
            snapshot_id=snap_id,
            tx_id=tx_id,
            created_at_ns=time.time_ns(),
            files=files,
            directories=frozenset(directories),
            tree_hash=tree_hash,
            scoped_paths=scoped,
        )

    @staticmethod
    def _compute_tree_hash(directories: set[str] | frozenset[str], files: dict[str, FileEntry]) -> str:
        """Compute deterministic Merkle manifest SHA-256 across all directories and files."""
        hasher = hashlib.sha256()
        for d in sorted(directories):
            hasher.update(f"D:{d}\n".encode("utf-8"))
        for rel_path in sorted(files):
            entry = files[rel_path]
            exec_bit = 1 if (os.name != "nt" and (entry.mode & 0o111) != 0) else 0
            hasher.update(
                f"F:{entry.rel_path}:{entry.size}:{entry.sha256}:{exec_bit}\n".encode("utf-8")
            )
        return hasher.hexdigest()

    @staticmethod
    def diff(before: SnapshotManifest, after: SnapshotManifest) -> WorkspaceDiff:
        """Compute exact structural and SHA-256 content diff between two manifests."""
        before_paths = set(before.files)
        after_paths = set(after.files)

        created_files = tuple(sorted(after_paths - before_paths))
        deleted_files = tuple(sorted(before_paths - after_paths))
        modified_files = tuple(
            sorted(
                p
                for p in (before_paths & after_paths)
                if before.files[p].sha256 != after.files[p].sha256
            )
        )

        created_dirs = tuple(sorted(after.directories - before.directories))
        deleted_dirs = tuple(sorted(before.directories - after.directories))

        content_digests: dict[str, dict[str, str | None]] = {}
        for p in created_files:
            content_digests[p] = {"before": None, "after": after.files[p].sha256}
        for p in modified_files:
            content_digests[p] = {
                "before": before.files[p].sha256,
                "after": after.files[p].sha256,
            }
        for p in deleted_files:
            content_digests[p] = {"before": before.files[p].sha256, "after": None}

        return WorkspaceDiff(
            created_files=created_files,
            modified_files=modified_files,
            deleted_files=deleted_files,
            created_dirs=created_dirs,
            deleted_dirs=deleted_dirs,
            content_digests=content_digests,
        )

    def commit(self, pre_manifest: SnapshotManifest) -> tuple[SnapshotManifest, WorkspaceDiff]:
        """Capture post-execution state, persist new blobs, and commit the transaction."""
        post_manifest = self.capture_with_scope(pre_manifest.tx_id, pre_manifest.scoped_paths)
        delta = self.diff(pre_manifest, post_manifest)
        self._last_committed = post_manifest
        return post_manifest, delta

    def capture_with_scope(
        self,
        tx_id: str,
        scoped_paths: tuple[str, ...],
        *,
        persist_blobs: bool = True,
    ) -> SnapshotManifest:
        manifest = self.capture(tx_id, persist_blobs=persist_blobs)
        if not scoped_paths:
            return manifest
        return SnapshotManifest(
            snapshot_id=manifest.snapshot_id,
            tx_id=manifest.tx_id,
            created_at_ns=manifest.created_at_ns,
            files=manifest.files,
            directories=manifest.directories,
            tree_hash=manifest.tree_hash,
            scoped_paths=scoped_paths,
        )

    def rollback(self, pre_manifest: SnapshotManifest) -> WorkspaceDiff:
        """Atomically restore ``workspace_root`` to ``pre_manifest`` and verify integrity.

        Returns the ``WorkspaceDiff`` describing all aborted mutations that were
        reverted during rollback.
        """
        dirty_manifest = self.capture(f"{pre_manifest.tx_id}-dirty", persist_blobs=False)
        aborted_diff = self.diff(pre_manifest, dirty_manifest)

        # 0. Remove any symlinks created inside workspace during failed transaction
        self._remove_untracked_symlinks()

        # 1. Resolve file <-> directory type collisions prior to restoration
        for rel_file in pre_manifest.files:
            target = self.workspace_root / Path(rel_file)
            if target.exists() and target.is_dir() and not target.is_symlink():
                _rmtree_force(target)

        for rel_dir in sorted(pre_manifest.directories, key=lambda p: (p.count("/"), len(p))):
            target_dir = self.workspace_root / Path(rel_dir)
            if target_dir.is_symlink() or (target_dir.exists() and not target_dir.is_dir()):
                _unlink_force(target_dir)

        # 2. Delete newly created files not present in pre_manifest
        for rel_created in aborted_diff.created_files:
            created_path = self.workspace_root / Path(rel_created)
            if created_path.exists() or created_path.is_symlink():
                if created_path.is_dir() and not created_path.is_symlink():
                    _rmtree_force(created_path)
                else:
                    _unlink_force(created_path)

        # 3. Remove newly created directories (deepest nested directories first)
        extra_dirs = sorted(
            dirty_manifest.directories - pre_manifest.directories,
            key=lambda p: (p.count("/"), len(p)),
            reverse=True,
        )
        for rel_dir in extra_dirs:
            dir_path = self.workspace_root / Path(rel_dir)
            if dir_path.exists():
                _rmtree_force(dir_path)

        # 4. Recreate any deleted directories (shallowest first)
        for rel_dir in sorted(pre_manifest.directories, key=lambda p: (p.count("/"), len(p))):
            dir_path = self.workspace_root / Path(rel_dir)
            dir_path.mkdir(parents=True, exist_ok=True)

        # 5. Restore deleted and modified files from content-addressed blob store
        for rel_file, entry in sorted(pre_manifest.files.items()):
            target = self.workspace_root / Path(rel_file)
            dirty_entry = dirty_manifest.files.get(rel_file)
            needs_restore = (
                dirty_entry is None
                or dirty_entry.sha256 != entry.sha256
                or dirty_entry.mode != entry.mode
                or not target.is_file()
            )
            if needs_restore:
                self.store.restore_to(entry.sha256, target, mode=entry.mode)

        # 6. Cryptographic post-rollback Merkle tree hash verification
        restored_manifest = self.capture(f"{pre_manifest.tx_id}-restored", persist_blobs=False)
        if restored_manifest.tree_hash != pre_manifest.tree_hash:
            raise RollbackIntegrityError(
                f"Rollback tree hash mismatch: expected {pre_manifest.tree_hash}, "
                f"got {restored_manifest.tree_hash}"
            )

        self._last_committed = pre_manifest
        return aborted_diff

    def _remove_untracked_symlinks(self) -> None:
        """Remove any symlinks inside workspace created by an aborted command."""
        for current_root, dirnames, filenames in os.walk(
            self.workspace_root, topdown=True, followlinks=False
        ):
            cur = Path(current_root)
            if self._is_internal_store_path(cur):
                dirnames[:] = []
                continue
            for name in list(dirnames):
                p = cur / name
                if p.is_symlink():
                    _unlink_force(p)
                    dirnames.remove(name)
            for name in filenames:
                p = cur / name
                if p.is_symlink():
                    _unlink_force(p)


def _cleanup_temp_store(store_path: Path) -> None:
    if store_path.exists():
        try:
            _rmtree_force(store_path)
        except OSError:
            pass
