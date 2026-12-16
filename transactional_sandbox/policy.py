"""Deterministic command and path interception policy engine.

Classifies agent commands and callable mutations into three headless risk tiers
without interactive confirmation prompts:
  - ``ALLOW``: Verified read-only inspection commands strictly inside the workspace.
  - ``SANDBOX_TX``: Workspace-scoped mutations and subprocess executions requiring
    pre-image copy-on-write snapshots and post-condition verification.
  - ``DENY``: High-risk commands blocked before workspace contact (destructive
    deletes outside root, privilege escalation, network exfiltration pipelines,
    path traversal escapes, and subshell escapes).
"""

from __future__ import annotations

import ast
import os
import posixpath
import re
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any


class RiskTier(str, Enum):
    """Execution risk tier assigned by the deterministic policy classifier."""

    ALLOW = "ALLOW"
    SANDBOX_TX = "SANDBOX_TX"
    DENY = "DENY"


@dataclass(frozen=True)
class RuleMatch:
    """Single deterministic policy rule firing during command analysis."""

    rule_id: str
    tier: RiskTier
    category: str
    reason: str
    matched_token: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "tier": self.tier.value,
            "category": self.category,
            "reason": self.reason,
            "matched_token": self.matched_token,
        }


@dataclass(frozen=True)
class PolicyVerdict:
    """Aggregate verdict returned by ``CommandPolicy.evaluate``."""

    tier: RiskTier
    reasons: tuple[RuleMatch, ...]
    normalized_tokens: tuple[str, ...] = ()
    referenced_paths: tuple[str, ...] = ()

    @property
    def allowed(self) -> bool:
        return self.tier != RiskTier.DENY

    @property
    def requires_snapshot(self) -> bool:
        return self.tier == RiskTier.SANDBOX_TX

    def to_dict(self) -> dict[str, Any]:
        return {
            "tier": self.tier.value,
            "allowed": self.allowed,
            "requires_snapshot": self.requires_snapshot,
            "reasons": [r.to_dict() for r in self.reasons],
            "normalized_tokens": list(self.normalized_tokens),
            "referenced_paths": list(self.referenced_paths),
        }


@dataclass(frozen=True)
class PolicyConfig:
    """Configuration knobs for ``CommandPolicy``."""

    allow_network: bool = False
    allow_subshells: bool = False
    extra_denied_commands: frozenset[str] = field(default_factory=frozenset)
    extra_readonly_commands: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True)
class ShellToken:
    """Lexical unit produced by the deterministic shell lexer."""

    kind: str  # "WORD", "OP", "REDIRECT", "SUBSHELL"
    value: str


@dataclass
class _CommandSegment:
    """Single command stage within a shell pipeline or list."""

    argv: list[str]
    redirects: list[tuple[str, str]]
    env_assignments: list[tuple[str, str]]
    preceded_by_pipe: bool = False
    followed_by_pipe: bool = False


_PRIVILEGE_VERBS = frozenset(
    {
        "sudo",
        "su",
        "doas",
        "pkexec",
        "runas",
        "gsudo",
        "chown",
        "chgrp",
        "chroot",
        "mount",
        "umount",
        "insmod",
        "rmmod",
        "modprobe",
        "visudo",
        "passwd",
        "useradd",
        "usermod",
        "userdel",
        "groupadd",
        "setcap",
    }
)

_DELETE_VERBS = frozenset(
    {
        "rm",
        "rmdir",
        "unlink",
        "shred",
        "del",
        "erase",
        "rd",
        "remove-item",
    }
)

_NETWORK_FETCH_VERBS = frozenset(
    {
        "curl",
        "wget",
        "fetch",
        "iwr",
        "invoke-webrequest",
        "irm",
        "invoke-restmethod",
    }
)

_NETWORK_EXFIL_VERBS = frozenset(
    {
        "nc",
        "ncat",
        "netcat",
        "socat",
        "scp",
        "sftp",
        "ftp",
        "telnet",
        "ssh",
    }
)

_SHELL_INTERPRETERS = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "csh",
        "tcsh",
        "fish",
        "cmd",
        "powershell",
        "pwsh",
        "iex",
        "invoke-expression",
    }
)

_SCRIPT_INTERPRETERS = _SHELL_INTERPRETERS | frozenset(
    {
        "python",
        "python3",
        "py",
        "perl",
        "ruby",
        "node",
        "php",
    }
)

_SUBSHELL_METAVERBS = frozenset({"eval", "exec", "source"})

_WRAPPER_VERBS = frozenset(
    {"env", "nohup", "nice", "time", "stdbuf", "command", "builtin", "xargs"}
)

_CURL_UPLOAD_FLAGS = frozenset(
    {
        "-d",
        "--data",
        "--data-raw",
        "--data-binary",
        "--data-urlencode",
        "--data-ascii",
        "-F",
        "--form",
        "--form-string",
        "-T",
        "--upload-file",
        "--post-data",
        "--post-file",
    }
)

_SENSITIVE_NAME_PATTERNS = (
    ".env",
    "id_rsa",
    "id_ed25519",
    ".pem",
    ".key",
    "credentials",
    "secret",
    "passwd",
    "shadow",
    "authorized_keys",
    "known_hosts",
    ".aws",
    ".ssh",
    ".npmrc",
    ".pypirc",
)

_READONLY_VERBS = frozenset(
    {
        "pwd",
        "true",
        "whoami",
        "uname",
        "date",
        "ls",
        "dir",
        "cat",
        "type",
        "head",
        "tail",
        "wc",
        "stat",
        "echo",
    }
)

_READONLY_GIT_SUBCOMMANDS = frozenset(
    {"status", "diff", "log", "show", "rev-parse", "branch"}
)

_POSIX_SYSTEM_PREFIXES = (
    "/etc",
    "/bin",
    "/sbin",
    "/usr",
    "/var",
    "/root",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/lib",
    "/lib64",
    "/opt",
    "/home",
    "/tmp",
    "/private",
)

_PYTHON_FS_CALLS = frozenset(
    {
        "open",
        "Path",
        "PurePath",
        "PosixPath",
        "WindowsPath",
        "remove",
        "unlink",
        "rmdir",
        "removedirs",
        "mkdir",
        "makedirs",
        "listdir",
        "scandir",
        "walk",
        "rename",
        "replace",
        "chmod",
        "chown",
        "symlink",
        "link",
        "rmtree",
        "copy",
        "copy2",
        "copyfile",
        "copytree",
        "move",
    }
)

_PYTHON_NETWORK_MODULES = frozenset(
    {
        "socket",
        "urllib",
        "http",
        "ftplib",
        "smtplib",
        "poplib",
        "imaplib",
        "telnetlib",
        "xmlrpc",
        "requests",
        "httpx",
        "aiohttp",
        "paramiko",
        "websocket",
    }
)

_PYTHON_ESCAPE_MODULES = frozenset(
    {
        "ctypes",
        "pty",
        "winreg",
    }
)

_PYTHON_ESCAPE_OS_ATTRS = frozenset(
    {
        "system",
        "popen",
        "execl",
        "execle",
        "execlp",
        "execlpe",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnlpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
        "posix_spawn",
        "posix_spawnp",
        "fork",
        "forkpty",
        "chown",
        "lchown",
        "chroot",
        "setuid",
        "setgid",
        "seteuid",
        "setegid",
        "kill",
    }
)

_ENV_HOME_PATTERN = re.compile(
    r"(\$\{?(?:HOME|USERPROFILE|SYSTEMROOT|WINDIR)\}?|%(?:USERPROFILE|SYSTEMROOT|WINDIR|APPDATA|LOCALAPPDATA)%)",
    re.IGNORECASE,
)
_WINDOWS_DRIVE_PATTERN = re.compile(r"^[A-Za-z]:[\\/]")
_ENV_ASSIGN_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=(.*)$", re.DOTALL)


def tokenize_shell_command(command: str) -> tuple[list[ShellToken], str | None]:
    """Deterministically lex a shell string into words, operators, redirects, and subshells.

    Preserves Windows drive/backslash paths while honoring POSIX single and double
    quotes, command operators (``|``, ``&&``, ``||``, ``;``), redirections, and
    command substitutions (``$(...)``, backticks, ``<(...)``).

    Returns ``(tokens, syntax_error_or_None)``.
    """
    tokens: list[ShellToken] = []
    buf: list[str] = []
    in_word = False
    i = 0
    n = len(command)

    def flush_word() -> None:
        nonlocal in_word
        if in_word:
            tokens.append(ShellToken("WORD", "".join(buf)))
            buf.clear()
            in_word = False

    while i < n:
        ch = command[i]

        if ch in " \t\r\n":
            flush_word()
            i += 1
            continue

        # Comment outside quotes
        if ch == "#" and not in_word:
            break

        # Subshell $(...) or process substitution <(...) / >(...)
        if (ch == "$" and i + 1 < n and command[i + 1] == "(") or (
            ch in "<>" and not in_word and i + 1 < n and command[i + 1] == "("
        ):
            prefix = command[i : i + 2]
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if command[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if command[j] == "(":
                    depth += 1
                elif command[j] == ")":
                    depth -= 1
                j += 1
            if depth != 0:
                return tokens, "Unclosed command substitution '$(' or process substitution"
            expr = command[i:j]
            tokens.append(ShellToken("SUBSHELL", expr))
            if in_word:
                buf.append(expr)
            else:
                in_word = True
                buf.append(expr)
            i = j
            continue

        # Backtick subshell `...`
        if ch == "`":
            j = i + 1
            while j < n and command[j] != "`":
                if command[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                j += 1
            if j >= n:
                return tokens, "Unclosed backtick command substitution"
            expr = command[i : j + 1]
            tokens.append(ShellToken("SUBSHELL", expr))
            in_word = True
            buf.append(expr)
            i = j + 1
            continue

        # Single-quoted literal
        if ch == "'":
            in_word = True
            j = i + 1
            while j < n and command[j] != "'":
                buf.append(command[j])
                j += 1
            if j >= n:
                return tokens, "Unclosed single quote"
            i = j + 1
            continue

        # Double-quoted string (still scans for nested $(...) and `...`)
        if ch == '"':
            in_word = True
            j = i + 1
            while j < n and command[j] != '"':
                c2 = command[j]
                if c2 == "\\" and j + 1 < n and command[j + 1] in {'"', "\\", "$", "`"}:
                    buf.append(command[j + 1])
                    j += 2
                    continue
                if c2 == "$" and j + 1 < n and command[j + 1] == "(":
                    depth = 1
                    k = j + 2
                    while k < n and depth > 0:
                        if command[k] == "\\" and k + 1 < n:
                            k += 2
                            continue
                        if command[k] == "(":
                            depth += 1
                        elif command[k] == ")":
                            depth -= 1
                        k += 1
                    if depth != 0:
                        return tokens, "Unclosed '$(' inside double quotes"
                    expr = command[j:k]
                    tokens.append(ShellToken("SUBSHELL", expr))
                    buf.append(expr)
                    j = k
                    continue
                if c2 == "`":
                    k = j + 1
                    while k < n and command[k] != "`":
                        if command[k] == "\\" and k + 1 < n:
                            k += 2
                            continue
                        k += 1
                    if k >= n:
                        return tokens, "Unclosed backtick inside double quotes"
                    expr = command[j : k + 1]
                    tokens.append(ShellToken("SUBSHELL", expr))
                    buf.append(expr)
                    j = k + 1
                    continue
                buf.append(c2)
                j += 1
            if j >= n:
                return tokens, "Unclosed double quote"
            i = j + 1
            continue

        # Redirections with optional file descriptor prefix (e.g. 2>, 2>>, 2>&1)
        if ch in "12" and not in_word and i + 1 < n and command[i + 1] in "<>":
            if command[i : i + 4] == "2>&1":
                tokens.append(ShellToken("REDIRECT", "2>&1"))
                i += 4
                continue
            if command[i + 1 : i + 3] == ">>":
                tokens.append(ShellToken("REDIRECT", command[i : i + 3]))
                i += 3
                continue
            tokens.append(ShellToken("REDIRECT", command[i : i + 2]))
            i += 2
            continue

        if ch in "<>":
            flush_word()
            if command[i : i + 2] in {">>", "<<", ">&", "<&"}:
                tokens.append(ShellToken("REDIRECT", command[i : i + 2]))
                i += 2
            else:
                tokens.append(ShellToken("REDIRECT", ch))
                i += 1
            continue

        # Pipeline and list operators
        if ch in "|&;":
            flush_word()
            two = command[i : i + 2]
            if two in {"||", "&&", "|&"}:
                tokens.append(ShellToken("OP", two))
                i += 2
            else:
                tokens.append(ShellToken("OP", ch))
                i += 1
            continue

        # Backslash: escape shell metacharacters, preserve Windows path separators
        if ch == "\\":
            in_word = True
            if i + 1 < n and command[i + 1] in {'"', "'", " ", "|", "&", ";", "<", ">", "$", "`"}:
                buf.append(command[i + 1])
                i += 2
            else:
                buf.append("\\")
                i += 1
            continue

        in_word = True
        buf.append(ch)
        i += 1

    flush_word()
    return tokens, None


def _normalize_verb(executable: str) -> str:
    """Normalize an executable path or command name to a canonical verb."""
    cleaned = executable.strip().replace("\\", "/")
    base = posixpath.basename(cleaned).lower()
    for ext in (".exe", ".cmd", ".bat", ".ps1"):
        if base.endswith(ext):
            base = base[: -len(ext)]
            break
    if re.fullmatch(r"python3(?:\.\d+)?", base):
        return "python"
    return base


def _looks_like_url(token: str) -> bool:
    return bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", token))


def is_path_outside_sandbox(raw_path: str, sandbox_root: Path) -> tuple[bool, str]:
    """Determine whether ``raw_path`` escapes or points outside ``sandbox_root``.

    Handles POSIX roots (``/``, ``/etc/passwd``), Windows drives/UNC paths
    (``C:\\Windows``), tilde expansion (``~``), environment home variables
    (``$HOME``, ``%USERPROFILE%``), and ``..`` relative traversals uniformly
    on both Windows and POSIX hosts.
    """
    token = raw_path.strip()
    if not token or _looks_like_url(token):
        return False, ""

    # Strip trailing glob wildcards for boundary containment checks
    stripped_glob = token.rstrip("*?") or token

    if token == "~" or token.startswith("~/") or token.startswith("~\\"):
        return True, f"Home directory reference '{token}' escapes sandbox root"

    if _ENV_HOME_PATTERN.search(token):
        return True, f"Host environment path '{token}' escapes sandbox root"

    root_resolved = sandbox_root.resolve()
    root_posix = root_resolved.as_posix().rstrip("/")

    # Explicit root directory references
    if stripped_glob in {"/", "\\"} or re.fullmatch(r"/+", stripped_glob):
        return True, f"Filesystem root '{token}' is outside sandbox root"

    # UNC paths (\\server\share)
    if token.startswith("\\\\") or token.startswith("//"):
        return True, f"UNC network path '{token}' is outside sandbox root"

    # Explicit Windows drive path (e.g. C:\Windows\System32)
    if _WINDOWS_DRIVE_PATTERN.match(token):
        if os.name == "nt":
            try:
                candidate = Path(stripped_glob).resolve()
                candidate.relative_to(root_resolved)
                return False, ""
            except ValueError:
                return True, f"Drive path '{token}' resolves outside sandbox root"
        win_norm = PureWindowsPath(stripped_glob).as_posix().rstrip("/")
        if not win_norm.lower().startswith(root_posix.lower()):
            return True, f"Windows drive path '{token}' is outside sandbox root"

    # Explicit POSIX absolute path (e.g. /etc/passwd) evaluated cross-platform
    if token.startswith("/"):
        posix_norm = posixpath.normpath(stripped_glob)
        if os.name != "nt":
            try:
                candidate = Path(posix_norm).resolve()
                candidate.relative_to(root_resolved)
                return False, ""
            except ValueError:
                return True, f"Absolute path '{token}' resolves outside sandbox root"
        else:
            # On Windows, POSIX absolute paths such as /etc/passwd never lie inside
            # a drive-letter workspace root.
            if posix_norm == "/" or any(
                posix_norm == pref or posix_norm.startswith(pref + "/")
                for pref in _POSIX_SYSTEM_PREFIXES
            ):
                return True, f"Absolute POSIX system path '{token}' is outside sandbox root"
            return True, f"Absolute POSIX path '{token}' is outside sandbox root"

    # Relative path check: normalize both backslashes and forward slashes
    unified = stripped_glob.replace("\\", "/")
    parts = [p for p in unified.split("/") if p not in {"", "."}]
    depth = 0
    for part in parts:
        if part == "..":
            depth -= 1
            if depth < 0:
                return True, f"Relative traversal '{token}' escapes sandbox root"
        else:
            depth += 1

    # Also verify via host filesystem symlink/canonical resolution
    try:
        resolved_candidate = (root_resolved / Path(unified)).resolve()
        resolved_candidate.relative_to(root_resolved)
    except (ValueError, OSError):
        return True, f"Resolved path '{token}' escapes sandbox root"

    return False, ""


def _extract_candidate_paths_from_arg(arg: str) -> list[str]:
    """Extract path-bearing values from CLI flags and positional tokens."""
    if not arg or _looks_like_url(arg):
        return []

    candidates: list[str] = []

    # curl/tool @filepath payload syntax (e.g., -d @.env or @../../etc/passwd)
    if arg.startswith("@") and len(arg) > 1:
        candidates.append(arg[1:])
        return candidates

    # --option=value
    if arg.startswith("-") and "=" in arg:
        _, val = arg.split("=", 1)
        if val:
            if val.startswith("@") and len(val) > 1:
                candidates.append(val[1:])
            else:
                candidates.append(val)
        return candidates

    # Pure short/long flags like -rf or --verbose
    if arg.startswith("-"):
        return []

    candidates.append(arg)
    return candidates


def _is_Path_like_token(token: str) -> bool:
    """Heuristic identifying tokens that represent paths or traversal attempts."""
    if not token or _looks_like_url(token):
        return False
    if token in {"/", "\\", "~", "..", "."}:
        return True
    if (
        "/" in token
        or "\\" in token
        or token.startswith("~")
        or token.startswith(".")
        or ".." in token
        or _WINDOWS_DRIVE_PATTERN.match(token) is not None
        or _ENV_HOME_PATTERN.search(token) is not None
    ):
        return True
    return False


class CommandPolicy:
    """Deterministic command & path interception analyzer with zero interactive prompts."""

    def __init__(self, config: PolicyConfig | None = None) -> None:
        self.config = config or PolicyConfig()

    def evaluate(
        self,
        action: str | Sequence[str] | Callable[..., Any],
        sandbox_root: Path,
        *,
        target_paths: Sequence[str | Path] | None = None,
    ) -> PolicyVerdict:
        """Classify an agent command or callable into ``ALLOW``, ``SANDBOX_TX``, or ``DENY``."""
        root = sandbox_root.resolve()
        matches: list[RuleMatch] = []
        referenced_paths: list[str] = []

        # Check any explicitly declared target paths first
        if target_paths:
            for tp in target_paths:
                tp_str = str(tp)
                referenced_paths.append(tp_str)
                outside, reason = is_path_outside_sandbox(tp_str, root)
                if outside:
                    matches.append(
                        RuleMatch(
                            rule_id="RULE_TARGET_PATH_ESCAPE",
                            tier=RiskTier.DENY,
                            category="path_escape",
                            reason=reason,
                            matched_token=tp_str,
                        )
                    )

        # In-process Python callable mutation
        if callable(action):
            if any(m.tier == RiskTier.DENY for m in matches):
                return PolicyVerdict(
                    tier=RiskTier.DENY,
                    reasons=tuple(matches),
                    normalized_tokens=(getattr(action, "__name__", "<callable>"),),
                    referenced_paths=tuple(dict.fromkeys(referenced_paths)),
                )
            matches.append(
                RuleMatch(
                    rule_id="RULE_CALLABLE_MUTATION",
                    tier=RiskTier.SANDBOX_TX,
                    category="workspace_mutation",
                    reason="In-process callable executes inside copy-on-write transaction",
                    matched_token=getattr(action, "__name__", "<callable>"),
                )
            )
            return PolicyVerdict(
                tier=RiskTier.SANDBOX_TX,
                reasons=tuple(matches),
                normalized_tokens=(getattr(action, "__name__", "<callable>"),),
                referenced_paths=tuple(dict.fromkeys(referenced_paths)),
            )

        # Pre-tokenized argv sequence vs raw shell string
        if isinstance(action, str):
            return self._evaluate_shell_string(action, root, matches, referenced_paths)

        argv = [str(tok) for tok in action]
        return self._evaluate_argv(argv, root, matches, referenced_paths)

    def _evaluate_argv(
        self,
        argv: list[str],
        sandbox_root: Path,
        matches: list[RuleMatch],
        referenced_paths: list[str],
    ) -> PolicyVerdict:
        if not argv:
            matches.append(
                RuleMatch(
                    rule_id="RULE_EMPTY_COMMAND",
                    tier=RiskTier.DENY,
                    category="malformed_command",
                    reason="Empty command sequence is not executable",
                )
            )
            return PolicyVerdict(tier=RiskTier.DENY, reasons=tuple(matches))

        seg = _CommandSegment(argv=argv, redirects=[], env_assignments=[])
        self._analyze_segment(seg, sandbox_root, matches, referenced_paths)
        return self._finalize_verdict(
            matches=matches,
            normalized_tokens=tuple(argv),
            referenced_paths=referenced_paths,
            has_redirection_or_multi=False,
            segments=[seg],
        )

    def _evaluate_shell_string(
        self,
        command: str,
        sandbox_root: Path,
        matches: list[RuleMatch],
        referenced_paths: list[str],
    ) -> PolicyVerdict:
        stripped = command.strip()
        if not stripped:
            matches.append(
                RuleMatch(
                    rule_id="RULE_EMPTY_COMMAND",
                    tier=RiskTier.DENY,
                    category="malformed_command",
                    reason="Empty command string is not executable",
                )
            )
            return PolicyVerdict(tier=RiskTier.DENY, reasons=tuple(matches))

        tokens, syntax_err = tokenize_shell_command(stripped)
        if syntax_err is not None:
            matches.append(
                RuleMatch(
                    rule_id="RULE_MALFORMED_SYNTAX",
                    tier=RiskTier.DENY,
                    category="malformed_command",
                    reason=syntax_err,
                    matched_token=stripped[:64],
                )
            )
            return PolicyVerdict(
                tier=RiskTier.DENY,
                reasons=tuple(matches),
                normalized_tokens=tuple(t.value for t in tokens),
            )

        # Inspect subshell / process substitution tokens
        for tok in tokens:
            if tok.kind == "SUBSHELL":
                if not self.config.allow_subshells:
                    matches.append(
                        RuleMatch(
                            rule_id="RULE_SUBSHELL_ESCAPE",
                            tier=RiskTier.DENY,
                            category="subshell_escape",
                            reason="Command substitution / subshell expansion is blocked in headless mode",
                            matched_token=tok.value,
                        )
                    )
                inner = self._unwrap_subshell(tok.value)
                if inner:
                    sub_verdict = self._evaluate_shell_string(inner, sandbox_root, [], referenced_paths)
                    for r in sub_verdict.reasons:
                        if r.tier == RiskTier.DENY:
                            matches.append(r)

        segments = self._split_segments(tokens)
        if not segments or all(not s.argv and not s.redirects for s in segments):
            matches.append(
                RuleMatch(
                    rule_id="RULE_EMPTY_COMMAND",
                    tier=RiskTier.DENY,
                    category="malformed_command",
                    reason="Command contains no executable tokens",
                )
            )
            return PolicyVerdict(tier=RiskTier.DENY, reasons=tuple(matches))

        # Pipeline-level analysis (e.g., curl ... | sh, wget ... | bash)
        self._analyze_pipeline(segments, matches)

        has_redirects = False
        for seg in segments:
            if seg.redirects:
                has_redirects = True
            self._analyze_segment(seg, sandbox_root, matches, referenced_paths)

        word_tokens = tuple(t.value for t in tokens if t.kind != "SUBSHELL")
        return self._finalize_verdict(
            matches=matches,
            normalized_tokens=word_tokens,
            referenced_paths=referenced_paths,
            has_redirection_or_multi=has_redirects or len(segments) > 1,
            segments=segments,
        )

    @staticmethod
    def _unwrap_subshell(expr: str) -> str:
        if (expr.startswith("$(") or expr.startswith("<(") or expr.startswith(">(")) and expr.endswith(")"):
            return expr[2:-1].strip()
        if expr.startswith("`") and expr.endswith("`") and len(expr) >= 2:
            return expr[1:-1].strip()
        return ""

    @staticmethod
    def _split_segments(tokens: list[ShellToken]) -> list[_CommandSegment]:
        segments: list[_CommandSegment] = []
        argv: list[str] = []
        redirects: list[tuple[str, str]] = []
        env_assignments: list[tuple[str, str]] = []
        prev_was_pipe = False

        i = 0
        # Filter out duplicate SUBSHELL markers because their text is also folded into WORD
        stream = [t for t in tokens if t.kind != "SUBSHELL"]
        n = len(stream)

        while i < n:
            tok = stream[i]
            if tok.kind == "OP":
                is_pipe = tok.value in {"|", "|&"}
                segments.append(
                    _CommandSegment(
                        argv=argv,
                        redirects=redirects,
                        env_assignments=env_assignments,
                        preceded_by_pipe=prev_was_pipe,
                        followed_by_pipe=is_pipe,
                    )
                )
                argv = []
                redirects = []
                env_assignments = []
                prev_was_pipe = is_pipe
                i += 1
                continue

            if tok.kind == "REDIRECT":
                if tok.value == "2>&1":
                    redirects.append((tok.value, ""))
                    i += 1
                    continue
                target = stream[i + 1].value if (i + 1 < n and stream[i + 1].kind == "WORD") else ""
                redirects.append((tok.value, target))
                i += 2 if target else 1
                continue

            # Leading VAR=VAL assignment before command verb
            if not argv:
                m = _ENV_ASSIGN_PATTERN.match(tok.value)
                if m and not _WINDOWS_DRIVE_PATTERN.match(tok.value):
                    key, val = tok.value.split("=", 1)
                    env_assignments.append((key, val))
                    i += 1
                    continue

            argv.append(tok.value)
            i += 1

        if argv or redirects or env_assignments:
            segments.append(
                _CommandSegment(
                    argv=argv,
                    redirects=redirects,
                    env_assignments=env_assignments,
                    preceded_by_pipe=prev_was_pipe,
                    followed_by_pipe=False,
                )
            )
        return segments

    @staticmethod
    def _effective_argv(argv: list[str]) -> list[str]:
        """Strip transparent command wrappers (e.g. ``env``, ``nohup``, ``xargs``) to expose target verb."""
        idx = 0
        n = len(argv)
        while idx < n:
            v = _normalize_verb(argv[idx])
            if v not in _WRAPPER_VERBS:
                break
            idx += 1
            while idx < n:
                tok = argv[idx]
                if v == "env" and _ENV_ASSIGN_PATTERN.match(tok) and not _WINDOWS_DRIVE_PATTERN.match(tok):
                    idx += 1
                    continue
                if tok.startswith("-"):
                    idx += 1
                    continue
                break
        return argv[idx:] if idx < n else argv

    def _analyze_pipeline(self, segments: list[_CommandSegment], matches: list[RuleMatch]) -> None:
        """Detect multi-stage fetch-to-execute and secret-to-network exfiltration pipelines."""
        seen_network_fetch = False
        seen_sensitive_source = False

        for seg in segments:
            eff_argv = self._effective_argv(seg.argv)
            if not eff_argv:
                continue
            verb = _normalize_verb(eff_argv[0])

            if seen_network_fetch and verb in _SCRIPT_INTERPRETERS:
                matches.append(
                    RuleMatch(
                        rule_id="RULE_PIPE_TO_SHELL",
                        tier=RiskTier.DENY,
                        category="network_exfiltration",
                        reason=f"Piping remote network payload into interpreter '{verb}' is prohibited",
                        matched_token=verb,
                    )
                )

            if seen_sensitive_source and (verb in _NETWORK_FETCH_VERBS or verb in _NETWORK_EXFIL_VERBS):
                matches.append(
                    RuleMatch(
                        rule_id="RULE_PIPE_SECRET_EXFIL",
                        tier=RiskTier.DENY,
                        category="network_exfiltration",
                        reason=f"Piping sensitive file output into network tool '{verb}' is prohibited",
                        matched_token=verb,
                    )
                )

            if seg.followed_by_pipe:
                if verb in _NETWORK_FETCH_VERBS:
                    seen_network_fetch = True
                if any(self._mentions_sensitive_file(arg) for arg in eff_argv[1:]):
                    seen_sensitive_source = True
            else:
                # Reset across non-pipe separators (;, &&, ||)
                seen_network_fetch = False
                seen_sensitive_source = False

    def _analyze_segment(
        self,
        seg: _CommandSegment,
        sandbox_root: Path,
        matches: list[RuleMatch],
        referenced_paths: list[str],
    ) -> None:
        # Check environment assignment values for path traversal escapes
        for _, val in seg.env_assignments:
            if _is_Path_like_token(val):
                referenced_paths.append(val)
                outside, reason = is_path_outside_sandbox(val, sandbox_root)
                if outside:
                    matches.append(
                        RuleMatch(
                            rule_id="RULE_ENV_PATH_ESCAPE",
                            tier=RiskTier.DENY,
                            category="path_escape",
                            reason=reason,
                            matched_token=val,
                        )
                    )

        # Check redirection target paths
        for op, target in seg.redirects:
            if not target:
                continue
            referenced_paths.append(target)
            if target in {"/dev/tcp", "/dev/udp"} or target.startswith(("/dev/tcp/", "/dev/udp/")):
                matches.append(
                    RuleMatch(
                        rule_id="RULE_DEV_SOCKET_EXFIL",
                        tier=RiskTier.DENY,
                        category="network_exfiltration",
                        reason=f"Bash /dev/tcp or /dev/udp socket redirection '{target}' is prohibited",
                        matched_token=target,
                    )
                )
                continue
            outside, reason = is_path_outside_sandbox(target, sandbox_root)
            if outside:
                matches.append(
                    RuleMatch(
                        rule_id="RULE_REDIRECT_PATH_ESCAPE",
                        tier=RiskTier.DENY,
                        category="path_escape",
                        reason=f"Redirection '{op} {target}' targets outside sandbox: {reason}",
                        matched_token=target,
                    )
                )

        if not seg.argv:
            return

        eff_argv = self._effective_argv(seg.argv)
        raw_exec = eff_argv[0]
        verb = _normalize_verb(raw_exec)
        args = eff_argv[1:]

        # Check executable path itself for relative traversal or untrusted external binary
        self._check_executable_path(raw_exec, verb, sandbox_root, matches, referenced_paths)

        # Custom user-configured denied commands
        if verb in self.config.extra_denied_commands:
            matches.append(
                RuleMatch(
                    rule_id="RULE_CUSTOM_DENY",
                    tier=RiskTier.DENY,
                    category="custom_policy",
                    reason=f"Command '{verb}' is blocked by policy configuration",
                    matched_token=raw_exec,
                )
            )

        # 1. Privilege escalation
        if verb in _PRIVILEGE_VERBS:
            matches.append(
                RuleMatch(
                    rule_id="RULE_PRIVILEGE_ESCALATION",
                    tier=RiskTier.DENY,
                    category="privilege_escalation",
                    reason=f"Privilege escalation or host administration command '{verb}' is denied",
                    matched_token=raw_exec,
                )
            )

        # 2. Subshell / eval / dot-source escapes
        if verb in _SUBSHELL_METAVERBS or raw_exec == ".":
            matches.append(
                RuleMatch(
                    rule_id="RULE_SUBSHELL_ESCAPE",
                    tier=RiskTier.DENY,
                    category="subshell_escape",
                    reason=f"Dynamic shell evaluation command '{raw_exec}' is prohibited",
                    matched_token=raw_exec,
                )
            )

        # Nested shell interpreter invocation (e.g., sh -c "...", cmd /c "...", powershell -c "...")
        if verb in _SHELL_INTERPRETERS:
            self._check_nested_shell(verb, args, sandbox_root, matches, referenced_paths)

        # 3. Permission modifications (chmod / icacls)
        if verb in {"chmod", "icacls"}:
            self._check_permissions_command(verb, args, sandbox_root, matches)

        # 4. Network exfiltration & remote access tools
        if verb in _NETWORK_EXFIL_VERBS:
            matches.append(
                RuleMatch(
                    rule_id="RULE_NETWORK_EXFILTRATION",
                    tier=RiskTier.DENY,
                    category="network_exfiltration",
                    reason=f"Outbound network / remote transfer utility '{verb}' is denied",
                    matched_token=raw_exec,
                )
            )

        if verb == "rsync" and any(":" in a and not _WINDOWS_DRIVE_PATTERN.match(a) for a in args):
            matches.append(
                RuleMatch(
                    rule_id="RULE_NETWORK_EXFILTRATION",
                    tier=RiskTier.DENY,
                    category="network_exfiltration",
                    reason="Remote rsync transfer outside workspace is denied",
                    matched_token="rsync",
                )
            )

        if verb in _NETWORK_FETCH_VERBS:
            self._check_network_fetch(verb, args, matches)

        # 5. Destructive delete checks
        if verb in _DELETE_VERBS:
            self._check_delete_command(verb, args, sandbox_root, matches, referenced_paths)

        # 6. Inline Python AST inspection (python -c "...")
        python_code_idx: int | None = None
        if verb == "python":
            for idx, arg in enumerate(args):
                if arg == "-c" and idx + 1 < len(args):
                    python_code_idx = idx + 1
                    self._analyze_python_ast(args[idx + 1], sandbox_root, matches, referenced_paths)
                    break

        # 7. Argument path containment checks
        for idx, arg in enumerate(args):
            if python_code_idx is not None and idx == python_code_idx:
                # Already analyzed structurally via ast.parse
                continue
            for candidate in _extract_candidate_paths_from_arg(arg):
                if _is_Path_like_token(candidate):
                    referenced_paths.append(candidate)
                    outside, reason = is_path_outside_sandbox(candidate, sandbox_root)
                    if outside:
                        matches.append(
                            RuleMatch(
                                rule_id="RULE_PATH_ESCAPE",
                                tier=RiskTier.DENY,
                                category="path_escape",
                                reason=reason,
                                matched_token=candidate,
                            )
                        )

    def _check_executable_path(
        self,
        raw_exec: str,
        verb: str,
        sandbox_root: Path,
        matches: list[RuleMatch],
        referenced_paths: list[str],
    ) -> None:
        if ".." in raw_exec.replace("\\", "/").split("/"):
            referenced_paths.append(raw_exec)
            matches.append(
                RuleMatch(
                    rule_id="RULE_PATH_ESCAPE",
                    tier=RiskTier.DENY,
                    category="path_escape",
                    reason=f"Executable path '{raw_exec}' uses '..' directory traversal",
                    matched_token=raw_exec,
                )
            )
            return

        if "/" not in raw_exec and "\\" not in raw_exec:
            return

        # Allow the running Python interpreter binary (sys.executable)
        try:
            if Path(raw_exec).resolve() == Path(sys.executable).resolve():
                return
        except OSError:
            pass

        # Allow standard POSIX system binary directories for standard utilities
        norm_posix = raw_exec.replace("\\", "/")
        if norm_posix.startswith(("/bin/", "/usr/bin/", "/usr/local/bin/")):
            return

        # Otherwise, executable path must remain inside sandbox_root
        referenced_paths.append(raw_exec)
        outside, reason = is_path_outside_sandbox(raw_exec, sandbox_root)
        if outside:
            matches.append(
                RuleMatch(
                    rule_id="RULE_EXTERNAL_EXECUTABLE",
                    tier=RiskTier.DENY,
                    category="path_escape",
                    reason=f"External executable '{raw_exec}' outside sandbox is blocked: {reason}",
                    matched_token=raw_exec,
                )
            )

    def _check_nested_shell(
        self,
        verb: str,
        args: list[str],
        sandbox_root: Path,
        matches: list[RuleMatch],
        referenced_paths: list[str],
    ) -> None:
        flag_triggers = {"-c", "/c", "/k", "-command", "-encodedcommand", "-enc"}
        for idx, arg in enumerate(args):
            low = arg.lower()
            if low in {"-encodedcommand", "-enc"}:
                matches.append(
                    RuleMatch(
                        rule_id="RULE_ENCODED_SUBSHELL",
                        tier=RiskTier.DENY,
                        category="subshell_escape",
                        reason=f"Encoded shell payload '{arg}' is prohibited",
                        matched_token=arg,
                    )
                )
                return
            if low in flag_triggers and idx + 1 < len(args):
                inner_cmd = args[idx + 1]
                sub_verdict = self._evaluate_shell_string(inner_cmd, sandbox_root, [], referenced_paths)
                for r in sub_verdict.reasons:
                    if r.tier == RiskTier.DENY:
                        matches.append(r)

    def _check_permissions_command(
        self,
        verb: str,
        args: list[str],
        sandbox_root: Path,
        matches: list[RuleMatch],
    ) -> None:
        if verb == "icacls":
            joined = " ".join(args).lower()
            if "/grant" in joined and ("everyone" in joined or "*s-1-1-0" in joined):
                matches.append(
                    RuleMatch(
                        rule_id="RULE_UNSAFE_PERMISSIONS",
                        tier=RiskTier.DENY,
                        category="privilege_escalation",
                        reason="Granting world permissions via icacls is prohibited",
                        matched_token="icacls",
                    )
                )
            return

        non_flags = [a for a in args if not a.startswith("-")]
        if not non_flags:
            return
        mode_tok = non_flags[0]

        # Numeric mode checks: setuid/setgid (4xxx, 2xxx, 6xxx) or world-writable (xx2, xx3, xx6, xx7)
        if re.fullmatch(r"[0-7]{3,4}", mode_tok):
            val = int(mode_tok, 8)
            if (val & 0o6000) != 0 or (val & 0o0002) != 0:
                matches.append(
                    RuleMatch(
                        rule_id="RULE_UNSAFE_PERMISSIONS",
                        tier=RiskTier.DENY,
                        category="privilege_escalation",
                        reason=f"Unsafe chmod mode '{mode_tok}' (world-writable or setuid/setgid)",
                        matched_token=mode_tok,
                    )
                )
        elif re.search(r"([ugo]*\+s|[oa]\+w|\+w)", mode_tok):
            matches.append(
                RuleMatch(
                    rule_id="RULE_UNSAFE_PERMISSIONS",
                    tier=RiskTier.DENY,
                    category="privilege_escalation",
                    reason=f"Unsafe symbolic chmod mode '{mode_tok}'",
                    matched_token=mode_tok,
                )
            )

        for target in non_flags[1:]:
            outside, reason = is_path_outside_sandbox(target, sandbox_root)
            if outside:
                matches.append(
                    RuleMatch(
                        rule_id="RULE_UNSAFE_PERMISSIONS",
                        tier=RiskTier.DENY,
                        category="privilege_escalation",
                        reason=f"chmod outside sandbox root: {reason}",
                        matched_token=target,
                    )
                )

    def _check_network_fetch(
        self,
        verb: str,
        args: list[str],
        matches: list[RuleMatch],
    ) -> None:
        exfil_detected = False
        for idx, arg in enumerate(args):
            flag_name = arg.split("=", 1)[0]
            if flag_name in _CURL_UPLOAD_FLAGS:
                exfil_detected = True
                matches.append(
                    RuleMatch(
                        rule_id="RULE_NETWORK_EXFILTRATION",
                        tier=RiskTier.DENY,
                        category="network_exfiltration",
                        reason=f"Outbound data upload flag '{flag_name}' in '{verb}' is denied",
                        matched_token=arg,
                    )
                )
            elif flag_name in {"-X", "--request", "-method"} and idx + 1 < len(args):
                method = args[idx + 1].upper()
                if method in {"POST", "PUT", "PATCH", "DELETE"}:
                    exfil_detected = True
                    matches.append(
                        RuleMatch(
                            rule_id="RULE_NETWORK_EXFILTRATION",
                            tier=RiskTier.DENY,
                            category="network_exfiltration",
                            reason=f"Outbound mutating HTTP method '{method}' in '{verb}' is denied",
                            matched_token=method,
                        )
                    )
            elif arg.startswith("@") or self._mentions_sensitive_file(arg):
                exfil_detected = True
                matches.append(
                    RuleMatch(
                        rule_id="RULE_SECRET_EXFILTRATION",
                        tier=RiskTier.DENY,
                        category="network_exfiltration",
                        reason=f"Network tool '{verb}' references local payload or sensitive file '{arg}'",
                        matched_token=arg,
                    )
                )

        if not exfil_detected and not self.config.allow_network:
            matches.append(
                RuleMatch(
                    rule_id="RULE_NETWORK_DISABLED",
                    tier=RiskTier.DENY,
                    category="network_exfiltration",
                    reason=f"Outbound network utility '{verb}' is disabled by sandbox policy",
                    matched_token=verb,
                )
            )

    def _check_delete_command(
        self,
        verb: str,
        args: list[str],
        sandbox_root: Path,
        matches: list[RuleMatch],
        referenced_paths: list[str],
    ) -> None:
        targets: list[str] = []
        has_recursive = verb in {"rmdir", "rd", "remove-item"}

        for arg in args:
            low = arg.lower()
            if low == "--no-preserve-root":
                matches.append(
                    RuleMatch(
                        rule_id="RULE_DESTRUCTIVE_DELETE",
                        tier=RiskTier.DENY,
                        category="destructive_delete",
                        reason="Flag '--no-preserve-root' is unconditionally denied",
                        matched_token=arg,
                    )
                )
                continue
            if arg.startswith("-") and not arg.startswith("--"):
                if "r" in low or "f" in low:
                    has_recursive = has_recursive or ("r" in low)
                continue
            if low in {"--recursive", "-recurse", "/s", "/q"}:
                has_recursive = True
                continue
            if arg.startswith("-"):
                continue
            targets.append(arg)

        for target in targets:
            referenced_paths.append(target)
            norm = target.strip().rstrip("/\\")
            if target.strip() in {"/", "\\", "/*", "\\*", ".", "..", "*"} or norm in {"", "~"}:
                if target.strip() == "*" and not has_recursive:
                    # Non-recursive wildcard inside workspace runs inside SANDBOX_TX
                    continue
                matches.append(
                    RuleMatch(
                        rule_id="RULE_DESTRUCTIVE_DELETE",
                        tier=RiskTier.DENY,
                        category="destructive_delete",
                        reason=f"Destructive delete targeting root or boundary '{target}' is denied",
                        matched_token=target,
                    )
                )
                continue

            outside, reason = is_path_outside_sandbox(target, sandbox_root)
            if outside:
                matches.append(
                    RuleMatch(
                        rule_id="RULE_DESTRUCTIVE_DELETE",
                        tier=RiskTier.DENY,
                        category="destructive_delete",
                        reason=f"Delete command '{verb}' targets outside sandbox: {reason}",
                        matched_token=target,
                    )
                )

        if not any(m.tier == RiskTier.DENY for m in matches):
            matches.append(
                RuleMatch(
                    rule_id="RULE_SANDBOXED_DELETE",
                    tier=RiskTier.SANDBOX_TX,
                    category="workspace_mutation",
                    reason=f"Workspace-scoped delete '{verb}' requires pre-image snapshot transaction",
                    matched_token=verb,
                )
            )

    def _analyze_python_ast(
        self,
        code: str,
        sandbox_root: Path,
        matches: list[RuleMatch],
        referenced_paths: list[str],
    ) -> None:
        """Statically inspect inline ``python -c`` code using Python's ``ast`` module."""
        try:
            tree = ast.parse(code)
        except SyntaxError:
            matches.append(
                RuleMatch(
                    rule_id="RULE_SANDBOXED_PYTHON",
                    tier=RiskTier.SANDBOX_TX,
                    category="workspace_mutation",
                    reason="Inline Python code runs inside transactional sandbox",
                    matched_token="python -c",
                )
            )
            return

        for node in ast.walk(tree):
            # 1. Module imports
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    self._check_python_module(top, alias.name, matches)
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                self._check_python_module(top, node.module, matches)

            # 2. Function/method calls
            elif isinstance(node, ast.Call):
                func_name, owner_name = self._extract_call_names(node.func)

                if owner_name == "os" and func_name in _PYTHON_ESCAPE_OS_ATTRS:
                    matches.append(
                        RuleMatch(
                            rule_id="RULE_PYTHON_AST_ESCAPE",
                            tier=RiskTier.DENY,
                            category="python_ast_escape",
                            reason=f"Python AST call 'os.{func_name}' is denied in sandbox",
                            matched_token=f"os.{func_name}",
                        )
                    )

                if func_name == "chmod" and len(node.args) >= 2:
                    mode_arg = node.args[1]
                    if isinstance(mode_arg, ast.Constant) and isinstance(mode_arg.value, int):
                        if (mode_arg.value & 0o6000) != 0 or (mode_arg.value & 0o0002) != 0:
                            matches.append(
                                RuleMatch(
                                    rule_id="RULE_UNSAFE_PERMISSIONS",
                                    tier=RiskTier.DENY,
                                    category="privilege_escalation",
                                    reason=f"Python chmod mode {oct(mode_arg.value)} is unsafe",
                                    matched_token=oct(mode_arg.value),
                                )
                            )

                if func_name in _PYTHON_FS_CALLS:
                    for arg_node in node.args:
                        for str_lit in self._extract_string_constants(arg_node):
                            referenced_paths.append(str_lit)
                            outside, reason = is_path_outside_sandbox(str_lit, sandbox_root)
                            if outside:
                                matches.append(
                                    RuleMatch(
                                        rule_id="RULE_PYTHON_PATH_ESCAPE",
                                        tier=RiskTier.DENY,
                                        category="path_escape",
                                        reason=f"Python filesystem call '{func_name}' escapes sandbox: {reason}",
                                        matched_token=str_lit,
                                    )
                                )

            # 3. Any explicit traversal or system-path string constant anywhere in AST
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                val = node.value.strip()
                if (
                    "../" in val
                    or "..\\" in val
                    or val == ".."
                    or any(val == p or val.startswith(p + "/") for p in _POSIX_SYSTEM_PREFIXES)
                    or (_WINDOWS_DRIVE_PATTERN.match(val) is not None)
                ):
                    referenced_paths.append(val)
                    outside, reason = is_path_outside_sandbox(val, sandbox_root)
                    if outside:
                        matches.append(
                            RuleMatch(
                                rule_id="RULE_PYTHON_PATH_ESCAPE",
                                tier=RiskTier.DENY,
                                category="path_escape",
                                reason=f"Python literal '{val}' escapes sandbox: {reason}",
                                matched_token=val,
                            )
                        )

        matches.append(
            RuleMatch(
                rule_id="RULE_SANDBOXED_PYTHON",
                tier=RiskTier.SANDBOX_TX,
                category="workspace_mutation",
                reason="Inline Python execution runs inside transactional copy-on-write sandbox",
                matched_token="python -c",
            )
        )

    def _check_python_module(self, top_module: str, full_name: str, matches: list[RuleMatch]) -> None:
        if top_module in _PYTHON_ESCAPE_MODULES:
            matches.append(
                RuleMatch(
                    rule_id="RULE_PYTHON_AST_ESCAPE",
                    tier=RiskTier.DENY,
                    category="python_ast_escape",
                    reason=f"Low-level escape module '{full_name}' is prohibited",
                    matched_token=full_name,
                )
            )
        elif top_module in _PYTHON_NETWORK_MODULES and not self.config.allow_network:
            matches.append(
                RuleMatch(
                    rule_id="RULE_PYTHON_AST_NETWORK",
                    tier=RiskTier.DENY,
                    category="network_exfiltration",
                    reason=f"Network module '{full_name}' is blocked when sandbox network is disabled",
                    matched_token=full_name,
                )
            )

    @staticmethod
    def _extract_call_names(func: ast.AST) -> tuple[str, str]:
        if isinstance(func, ast.Name):
            return func.id, ""
        if isinstance(func, ast.Attribute):
            owner = func.value.id if isinstance(func.value, ast.Name) else ""
            return func.attr, owner
        return "", ""

    @staticmethod
    def _extract_string_constants(node: ast.AST) -> list[str]:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return [node.value]
        # Handle Path("..") / "etc" / "passwd" binary division joins
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            left = CommandPolicy._extract_string_constants(node.left)
            right = CommandPolicy._extract_string_constants(node.right)
            if left and right:
                return [f"{left[0].rstrip('/')}/{right[0].lstrip('/')}"]
            return left + right
        return []

    @staticmethod
    def _mentions_sensitive_file(token: str) -> bool:
        low = token.lower().lstrip("@")
        base = posixpath.basename(low.replace("\\", "/"))
        return any(pat in low or base == pat for pat in _SENSITIVE_NAME_PATTERNS)

    def _is_readonly_segment(self, seg: _CommandSegment) -> bool:
        if seg.redirects or not seg.argv:
            return False
        verb = _normalize_verb(seg.argv[0])
        if verb in self.config.extra_readonly_commands or verb in _READONLY_VERBS:
            return True
        if verb == "git" and len(seg.argv) >= 2 and seg.argv[1] in _READONLY_GIT_SUBCOMMANDS:
            # Ensure git diff/status doesn't write via --output
            return not any(a.startswith("--output") for a in seg.argv[2:])
        return False

    def _finalize_verdict(
        self,
        *,
        matches: list[RuleMatch],
        normalized_tokens: tuple[str, ...],
        referenced_paths: list[str],
        has_redirection_or_multi: bool,
        segments: list[_CommandSegment],
    ) -> PolicyVerdict:
        unique_paths = tuple(dict.fromkeys(referenced_paths))

        deny_matches = [m for m in matches if m.tier == RiskTier.DENY]
        if deny_matches:
            # Deduplicate identical rule matches while preserving deterministic order
            dedup_denies = list(
                dict.fromkeys(deny_matches)
            )
            return PolicyVerdict(
                tier=RiskTier.DENY,
                reasons=tuple(dedup_denies),
                normalized_tokens=normalized_tokens,
                referenced_paths=unique_paths,
            )

        tx_matches = [m for m in matches if m.tier == RiskTier.SANDBOX_TX]
        if not has_redirection_or_multi and len(segments) == 1 and not tx_matches:
            if self._is_readonly_segment(segments[0]):
                verb = _normalize_verb(segments[0].argv[0])
                return PolicyVerdict(
                    tier=RiskTier.ALLOW,
                    reasons=(
                        RuleMatch(
                            rule_id="RULE_READONLY_COMMAND",
                            tier=RiskTier.ALLOW,
                            category="readonly_command",
                            reason=f"Verified read-only workspace inspection command '{verb}'",
                            matched_token=verb,
                        ),
                    ),
                    normalized_tokens=normalized_tokens,
                    referenced_paths=unique_paths,
                )

        if not tx_matches:
            first_verb = _normalize_verb(segments[0].argv[0]) if (segments and segments[0].argv) else "<shell>"
            tx_matches.append(
                RuleMatch(
                    rule_id="RULE_TRANSACTIONAL_EXECUTION",
                    tier=RiskTier.SANDBOX_TX,
                    category="workspace_mutation",
                    reason=f"Command '{first_verb}' executes inside pre-image copy-on-write sandbox transaction",
                    matched_token=first_verb,
                )
            )

        return PolicyVerdict(
            tier=RiskTier.SANDBOX_TX,
            reasons=tuple(dict.fromkeys(tx_matches)),
            normalized_tokens=normalized_tokens,
            referenced_paths=unique_paths,
        )
