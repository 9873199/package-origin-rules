from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from pip._vendor.packaging.version import Version
from pip._vendor.packaging.version import parse as parse_version

from pip._internal.models.link import Link

if TYPE_CHECKING:
    from pip._internal.models.source_policy import SourceIdentity


@dataclass(frozen=True, slots=True)
class InstallationCandidate:
    """Represents a potential "candidate" for installation."""

    name: str
    version: Version
    link: Link
    locked: bool

    def __init__(
        self, name: str, version: str, link: Link, locked: bool = False
    ) -> None:
        object.__setattr__(self, "name", name)
        object.__setattr__(self, "version", parse_version(version))
        object.__setattr__(self, "link", link)
        object.__setattr__(self, "locked", locked)

    def __str__(self) -> str:
        return f"{self.name!r} candidate (version {self.version} at {self.link})"

    @property
    def source_identity(self) -> SourceIdentity | None:
        return self.link.source

    @property
    def source(self) -> SourceIdentity | None:
        return self.link.source
