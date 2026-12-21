"""Published Data Domains state for Settings and saved-configuration health."""
from __future__ import annotations

import json
import os
import stat
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

DEFAULT_SETTINGS_PROFILE_MAX_MINUTES = 24 * 60


def utc_timestamp(value: str) -> datetime | None:
    try:
        timestamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return timestamp.replace(tzinfo=timezone.utc) if timestamp.tzinfo is None else timestamp.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def profile_freshness(ready: bool, timestamp: str, max_minutes: int, now: datetime) -> dict:
    success = utc_timestamp(timestamp) if ready else None
    expires = success + timedelta(minutes=max_minutes) if success is not None else None
    if expires is None:
        state = "unknown" if ready else "not_built"
    else:
        state = "stale" if now > expires else "fresh"
    return {
        "profile_freshness": state,
        "profile_age_minutes": round(max(0, (now - success).total_seconds()) / 60, 2) if success else None,
        "profile_fresh_max_minutes": max_minutes,
        "profile_expires_at": expires.isoformat() if expires else "",
        "profile_stale": state == "stale",
    }


def publish_json(path: Path, payload: dict) -> None:
    """Replace a complete profile or refresh status in one filesystem operation."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            if path.exists():
                os.fchmod(output.fileno(), stat.S_IMODE(path.stat().st_mode))
            json.dump(payload, output, indent=2, allow_nan=False)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)
