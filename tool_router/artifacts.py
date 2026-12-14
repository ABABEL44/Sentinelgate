"""Storage for tool results ("artifacts").

Every analysis step saves what it found as a small JSON file. Later steps
(vulnerability matching, remediation planning, reports) read these files by id
instead of trusting text passed in by a caller. Each artifact carries a SHA-256
of its data, so a file edited on disk is noticed when it is loaded.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
ARTIFACT_ID_RE = re.compile(r"^[0-9a-f]{32}$")
MAX_ARTIFACT_BYTES = 4 * 1024 * 1024


class ArtifactError(RuntimeError):
    """An artifact is missing, malformed, too large or has been altered."""


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def data_digest(data: Any) -> str:
    return hashlib.sha256(canonical_json(data)).hexdigest()


class ArtifactStore:
    def __init__(self, directory: str | Path | None = None) -> None:
        self.directory = Path(
            directory or os.environ.get("ARTIFACTS_DIR") or ROOT / "artifacts"
        )

    def _path(self, artifact_id: str) -> Path:
        if not isinstance(artifact_id, str) or not ARTIFACT_ID_RE.match(artifact_id):
            raise ArtifactError("Invalid result id")
        return self.directory / f"{artifact_id}.json"

    def save(
        self,
        *,
        tool: str,
        user: str,
        role: str,
        request_id: str,
        target: dict[str, Any],
        summary: str,
        data: dict[str, Any],
    ) -> dict[str, Any]:
        record = {
            "id": uuid.uuid4().hex,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "tool": tool,
            "user": user,
            "role": role,
            "request_id": request_id,
            "target": target,
            "summary": summary,
            "data": data,
            "data_sha256": data_digest(data),
        }
        payload = json.dumps(record, sort_keys=True, ensure_ascii=False, indent=1).encode("utf-8")
        if len(payload) > MAX_ARTIFACT_BYTES:
            raise ArtifactError("Result is too large to store")

        self.directory.mkdir(parents=True, exist_ok=True)
        final = self._path(record["id"])
        temp = final.with_suffix(".tmp")
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
        os.replace(temp, final)  # atomic: readers never see half a file
        return record

    def get(self, artifact_id: str) -> dict[str, Any]:
        path = self._path(artifact_id)
        try:
            if path.stat().st_size > MAX_ARTIFACT_BYTES:
                raise ArtifactError("Stored result is too large")
            record = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise ArtifactError("No result with that id") from exc
        except (OSError, json.JSONDecodeError) as exc:
            raise ArtifactError(f"Stored result could not be read: {exc}") from exc

        if (
            not isinstance(record, dict)
            or record.get("id") != artifact_id
            or record.get("data_sha256") != data_digest(record.get("data"))
        ):
            raise ArtifactError("Stored result failed its integrity check")
        return record

    def list(self, limit: int = 50, tool: str | None = None) -> list[dict[str, Any]]:
        """Newest first, without the bulky ``data`` field."""
        if not self.directory.is_dir():
            return []
        files = sorted(
            (p for p in self.directory.glob("*.json") if ARTIFACT_ID_RE.match(p.stem)),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        items = []
        for path in files:
            try:
                record = self.get(path.stem)
            except ArtifactError:
                continue
            if tool and record["tool"] != tool:
                continue
            items.append({k: v for k, v in record.items() if k != "data"})
            if len(items) >= limit:
                break
        return items


STORE = ArtifactStore()
