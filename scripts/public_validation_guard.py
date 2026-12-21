"""Opt-in filesystem trap for public development validation.

The trap is intentionally inert unless requested by the aggregate validation
probe. It rejects protected files and enumeration of parent directories that
contain protected generated artifacts, proving normal validation uses explicit
public train/dev inputs.
"""

from __future__ import annotations

import builtins
import glob
import io
import os
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Iterator, Sequence


class ProtectedEvaluationAccessError(PermissionError):
    """Raised when public validation attempts protected evaluation access."""


_ACTIVE_TRAP: Any = None
_RESOLVING_PATH: ContextVar[bool] = ContextVar("protected_guard_resolving", default=False)


def _absolute(path: Any) -> Path | None:
    if isinstance(path, int):
        return None
    try:
        return Path(os.path.abspath(os.fspath(path)))
    except (TypeError, ValueError):
        return None


def _default_protected_files(root: Path) -> tuple[Path, ...]:
    generated = root / "benchmarks" / "scenario_splits" / "generated"
    return (
        root / "benchmarks" / "holdout_eval21_cases.json",
        root / "benchmarks" / "natural_language_semantic_holdout_v1.json",
        generated / "holdout.json",
        generated / "manifest.json",
    )


def _default_traversal_roots(root: Path) -> tuple[Path, ...]:
    return (
        root / "benchmarks",
        root / "benchmarks" / "scenario_splits",
        root / "benchmarks" / "scenario_splits" / "generated",
        root / "artifacts",
    )


@contextmanager
def protected_access_trap(
    *,
    root: Path | None = None,
    protected_files: Sequence[Path] | None = None,
    protected_directories: Sequence[Path] | None = None,
    traversal_roots: Sequence[Path] | None = None,
) -> Iterator[None]:
    """Reject protected file access and broad protected-directory traversal."""
    project_root = (root or Path.cwd()).resolve()
    protected = {
        _absolute(path)
        for path in (protected_files or _default_protected_files(project_root))
    }
    traversal = {
        _absolute(path)
        for path in (traversal_roots or _default_traversal_roots(project_root))
    }
    protected.discard(None)
    traversal.discard(None)

    directories = {
        path.resolve() for path in (
            protected_directories if protected_directories is not None
            else (project_root / "artifacts" / "protected",)
        )
    }
    protected = {path.resolve() for path in protected}
    traversal = {path.resolve() for path in traversal}

    def normalize(path: Any, dir_fd: int | None = None) -> Path | None:
        # Resolve aliases using the original metadata operations. Context-local
        # recursion protection avoids reopening the guard in other threads.
        token = _RESOLVING_PATH.set(True)
        try:
            if isinstance(path, int):
                path = os.readlink(f"/proc/self/fd/{path}")
            elif dir_fd is not None and not os.path.isabs(path):
                path = os.path.join(os.readlink(f"/proc/self/fd/{dir_fd}"), path)
            normalized = _absolute(path)
            return Path(os.path.realpath(normalized)) if normalized else None
        except OSError as exc:
            raise ProtectedEvaluationAccessError("public_validation_unresolved_descriptor") from exc
        finally:
            _RESOLVING_PATH.reset(token)

    def in_protected_directory(path: Path | None) -> bool:
        return path is not None and any(path == item or item in path.parents for item in directories)

    def guard_file(path: Any, dir_fd: int | None = None) -> None:
        normalized = normalize(path, dir_fd)
        if normalized in protected or in_protected_directory(normalized):
            raise ProtectedEvaluationAccessError(
                f"public_validation_protected_file_access:{normalized}"
            )

    def guard_traversal(path: Any) -> None:
        normalized = normalize(path)
        if normalized in traversal or in_protected_directory(normalized):
            raise ProtectedEvaluationAccessError(
                f"public_validation_protected_directory_traversal:{normalized}"
            )

    original_builtin_open = builtins.open
    original_io_open = io.open
    original_os_open = os.open
    original_os_stat = os.stat
    original_os_lstat = os.lstat
    original_os_listdir = os.listdir
    original_os_scandir = os.scandir
    original_os_walk = os.walk
    original_path_iterdir = Path.iterdir
    original_path_glob = Path.glob
    original_path_rglob = Path.rglob
    original_glob = glob.glob
    original_iglob = glob.iglob

    def guarded_builtin_open(file: Any, *args: Any, **kwargs: Any) -> Any:
        guard_file(file)
        return original_builtin_open(file, *args, **kwargs)

    def guarded_io_open(file: Any, *args: Any, **kwargs: Any) -> Any:
        guard_file(file)
        return original_io_open(file, *args, **kwargs)

    def guarded_os_open(file: Any, *args: Any, **kwargs: Any) -> Any:
        guard_file(file, kwargs.get("dir_fd"))
        return original_os_open(file, *args, **kwargs)

    def guarded_os_stat(path: Any, *args: Any, **kwargs: Any) -> Any:
        if not _RESOLVING_PATH.get():
            guard_file(path, kwargs.get("dir_fd"))
        return original_os_stat(path, *args, **kwargs)

    def guarded_os_lstat(path: Any, *args: Any, **kwargs: Any) -> Any:
        if not _RESOLVING_PATH.get():
            guard_file(path, kwargs.get("dir_fd"))
        return original_os_lstat(path, *args, **kwargs)

    def guarded_os_listdir(path: Any = ".") -> Any:
        guard_traversal(path)
        return original_os_listdir(path)

    def guarded_os_scandir(path: Any = ".") -> Any:
        guard_traversal(path)
        return original_os_scandir(path)

    def guarded_os_walk(top: Any, *args: Any, **kwargs: Any) -> Any:
        guard_traversal(top)
        return original_os_walk(top, *args, **kwargs)

    def guarded_path_iterdir(path: Path) -> Any:
        guard_traversal(path)
        return original_path_iterdir(path)

    def guarded_path_glob(path: Path, pattern: str) -> Any:
        guard_traversal(path)
        return original_path_glob(path, pattern)

    def guarded_path_rglob(path: Path, pattern: str) -> Any:
        guard_traversal(path)
        return original_path_rglob(path, pattern)

    def guarded_glob(pattern: Any, *args: Any, **kwargs: Any) -> Any:
        guard_traversal(Path(str(pattern)).parent)
        return original_glob(pattern, *args, **kwargs)

    def guarded_iglob(pattern: Any, *args: Any, **kwargs: Any) -> Any:
        guard_traversal(Path(str(pattern)).parent)
        return original_iglob(pattern, *args, **kwargs)

    builtins.open = guarded_builtin_open
    io.open = guarded_io_open
    os.open = guarded_os_open
    os.stat = guarded_os_stat
    os.lstat = guarded_os_lstat
    os.listdir = guarded_os_listdir
    os.scandir = guarded_os_scandir
    os.walk = guarded_os_walk
    Path.iterdir = guarded_path_iterdir
    Path.glob = guarded_path_glob
    Path.rglob = guarded_path_rglob
    glob.glob = guarded_glob
    glob.iglob = guarded_iglob
    try:
        yield
    finally:
        builtins.open = original_builtin_open
        io.open = original_io_open
        os.open = original_os_open
        os.stat = original_os_stat
        os.lstat = original_os_lstat
        os.listdir = original_os_listdir
        os.scandir = original_os_scandir
        os.walk = original_os_walk
        Path.iterdir = original_path_iterdir
        Path.glob = original_path_glob
        Path.rglob = original_path_rglob
        glob.glob = original_glob
        glob.iglob = original_iglob


def install_from_environment() -> None:
    """Install the default trap only for the explicit aggregate probe."""
    if os.environ.get("AGTSMITH_PUBLIC_VALIDATION_TRAP") != "1":
        return
    global _ACTIVE_TRAP
    _ACTIVE_TRAP = protected_access_trap()
    _ACTIVE_TRAP.__enter__()
