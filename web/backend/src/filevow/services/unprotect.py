"""Stop protecting a folder or file.

Unprotecting removes FileVow's own records for the path: the signed baselines, their
version history and the encrypted mirror copies that nothing else needs. The user's
real files are never touched. History is kept where it is evidence:

* open changes for the path are closed (with the reason "no longer protected");
* past changes, verification results and the audit log stay, detached from the deleted
  baselines, because a history that can be quietly shortened can't be trusted;
* evidence copies saved by Restore or Delete file stay in the vault.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from sqlalchemy import delete, or_, select, update
from sqlalchemy.orm import Session

from filevow.core.paths import is_within
from filevow.db.base import utcnow
from filevow.db.enums import OPEN_REVIEW_STATUSES, ReviewStatus
from filevow.db.models import (
    ChangeEvent,
    FileBaseline,
    FileVersion,
    MirrorObject,
    MonitoredPath,
    VerificationResult,
)
from filevow.services import audit
from filevow.vault import MirrorVault

log = logging.getLogger(__name__)

CLOSE_REASON = "Folder is no longer protected"


@dataclass(frozen=True)
class UnprotectSummary:
    path: str
    files: int
    closed_changes: int
    deleted_backups: int


def unprotect_path(
    session: Session, vault: MirrorVault, monitored: MonitoredPath, *, actor_user_id: int | None
) -> UnprotectSummary:
    baseline_ids = list(
        session.scalars(select(FileBaseline.id).where(FileBaseline.monitored_path_id == monitored.id))
    )
    now = utcnow()

    # 1. Close open changes for this path (protected files and new files found in it).
    open_events = session.scalars(
        select(ChangeEvent).where(
            ChangeEvent.review_status.in_(OPEN_REVIEW_STATUSES),
            ChangeEvent.owner_id.is_(None)
            if monitored.owner_id is None
            else ChangeEvent.owner_id == monitored.owner_id,
        )
    ).all()
    closed = 0
    for event in open_events:
        if event.file_baseline_id in baseline_ids or is_within(event.file_path, monitored.path):
            event.review_status = ReviewStatus.REJECTED
            event.reviewed_by = actor_user_id
            event.reviewed_at = now
            event.review_reason = CLOSE_REASON
            closed += 1

    # 2. Remember which encrypted copies these records used, then delete the records.
    candidate_objects: set[int] = set()
    if baseline_ids:
        candidate_objects.update(
            oid
            for oid in session.scalars(
                select(FileBaseline.mirror_object_id).where(FileBaseline.id.in_(baseline_ids))
            )
            if oid is not None
        )
        candidate_objects.update(
            oid
            for oid in session.scalars(
                select(FileVersion.mirror_object_id).where(FileVersion.file_baseline_id.in_(baseline_ids))
            )
            if oid is not None
        )
        # History rows stay, but no longer point at the deleted baselines.
        session.execute(
            update(ChangeEvent)
            .where(ChangeEvent.file_baseline_id.in_(baseline_ids))
            .values(file_baseline_id=None)
        )
        session.execute(
            update(VerificationResult)
            .where(VerificationResult.file_baseline_id.in_(baseline_ids))
            .values(file_baseline_id=None)
        )
        session.execute(delete(FileVersion).where(FileVersion.file_baseline_id.in_(baseline_ids)))
        session.execute(delete(FileBaseline).where(FileBaseline.id.in_(baseline_ids)))

    path, owner_id, path_id = monitored.path, monitored.owner_id, monitored.id
    session.delete(monitored)
    session.flush()

    # 3. Delete encrypted copies that no other file, version or evidence still uses.
    deleted_backups = 0
    for object_id in candidate_objects:
        still_used = session.scalar(
            select(MirrorObject.id).where(
                MirrorObject.id == object_id,
                or_(
                    select(FileBaseline.id).where(FileBaseline.mirror_object_id == object_id).exists(),
                    select(FileVersion.id).where(FileVersion.mirror_object_id == object_id).exists(),
                    select(ChangeEvent.id).where(ChangeEvent.evidence_object_id == object_id).exists(),
                ),
            )
        )
        if still_used is not None:
            continue
        mirror = session.get(MirrorObject, object_id)
        if mirror is None:
            continue
        try:
            vault.object_path(mirror.sha256).unlink(missing_ok=True)
        except OSError as exc:  # keep going: a leftover encrypted blob is harmless
            log.warning("could not delete backup copy %s: %s", mirror.sha256[:12], exc)
        session.delete(mirror)
        deleted_backups += 1

    audit.record_event(
        session,
        "PATH_REMOVED",
        actor_user_id=actor_user_id,
        owner_id=owner_id,
        target_type="monitored_path",
        target_id=path_id,
        details={
            "path": path,
            "files": len(baseline_ids),
            "closed_changes": closed,
            "deleted_backups": deleted_backups,
        },
    )
    return UnprotectSummary(path, len(baseline_ids), closed, deleted_backups)
