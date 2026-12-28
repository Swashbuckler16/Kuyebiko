"""Notification policy only. Current correlated identities cannot authorize a match."""

from datetime import datetime, timedelta
from pathlib import PureWindowsPath
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator


class Suppression(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", str_strip_whitespace=True)
    rule_id: str = Field(min_length=1)
    approved_by: str = Field(min_length=1)
    reason: str = Field(min_length=1)
    root_id: str = Field(min_length=1)
    relative_file: str = Field(min_length=1)
    image_sha256: str = Field(pattern="^[0-9a-f]{64}$")
    approved_at: AwareDatetime
    expires_at: AwareDatetime
    reviewed_at: AwareDatetime
    revoked_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def narrow_scope(self):
        path = PureWindowsPath(self.relative_file)
        if (
            path.anchor
            or not path.parts
            or ".." in path.parts
            or any(c in self.relative_file for c in '*?:"<>|')
            or self.relative_file != path.as_posix()
            or any(part.endswith((" ", ".")) for part in path.parts)
        ):
            raise ValueError("An exact canonical relative file is required")
        if not self.approved_at <= self.reviewed_at < self.expires_at:
            raise ValueError("Invalid approval or review time")
        if self.expires_at - self.approved_at > timedelta(days=30):
            raise ValueError("Review and renew within 30 days")
        return self


class NotificationAudit(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    evaluation_id: str = Field(min_length=1)
    rule: Suppression
    checked_at: AwareDatetime
    decision: Literal["deliver", "suppress"]


def review_notification(
    rule: Suppression,
    *,
    evaluation_id: str,
    now: datetime,
    root_id: str,
    relative_file: str,
    verified_image_sha256: str | None = None,
    confirmed: bool = False,
) -> NotificationAudit:
    """Review one notification for a single file, never filter detection input."""
    matches = (
        confirmed is True
        and verified_image_sha256 == rule.image_sha256
        and root_id == rule.root_id
        and relative_file == rule.relative_file
        and rule.reviewed_at <= now < rule.expires_at
        and rule.revoked_at is None
    )
    return NotificationAudit(
        evaluation_id=evaluation_id,
        rule=rule,
        checked_at=now,
        decision="suppress" if matches else "deliver",
    )
