"""Package source (provenance) policy.

The policy is deliberately expressed in terms of the location that produced a
distribution, not in terms of package metadata.  In particular, the
``download_url`` (or any similar) field inside a distribution's metadata is
never used to decide whether a source is trusted.

Index responses establish their identity from the configured index location
that was requested.  If the request is redirected, the identity stays attached
to the trusted configured location while the final URL is retained as audit
evidence.  File links listed by that response (including links to a CDN or any
other artifact host) inherit the same identity: they are artifacts *of that
index response*, not standalone direct URLs.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import urllib.parse
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from pip._vendor.packaging.utils import (
    InvalidSdistFilename,
    InvalidWheelFilename,
    canonicalize_name,
    parse_sdist_filename,
    parse_wheel_filename,
)

from pip._internal.exceptions import (
    ConfigurationError,
    PackageSourcePolicyError,
)
from pip._internal.models.index import PyPI, TestPyPI
from pip._internal.models.link import Link
from pip._internal.utils.hashes import Hashes

_DEFAULT_PORTS = {"http": 80, "https": 443}
_GLOB_CHARS = frozenset("*?[")
_HASH_STRING_RE = re.compile(r"^(?P<name>[A-Za-z0-9_-]+)\s*[:=]\s*(?P<value>[^:=\s]+)$")
_DEFAULT_INDEX_ALIASES = {
    "pypi": PyPI.simple_url,
    "pypi.org": PyPI.simple_url,
    "testpypi": TestPyPI.simple_url,
    "test-pypi": TestPyPI.simple_url,
    "test.pypi.org": TestPyPI.simple_url,
}


def _policy_name(name: str | None) -> str | None:
    if not name:
        return None
    # Policy lookup is for the base project; extras do not create a separate
    # authority and must not be usable to dodge a base-package rule.
    name = name.split("[", 1)[0]
    return canonicalize_name(name)


def _normalize_source_url(url: str) -> str:
    """Return a stable identity for a source location.

    Credentials, query strings and fragments are intentionally omitted.  The
    path is unquoted and slash-normalized so that superficially different
    spellings of the same index page compare equal.
    """
    if not url:
        return ""

    parsed = urllib.parse.urlsplit(url)
    if not parsed.scheme and not parsed.netloc:
        # Host-only or path-only source patterns are still useful for policy
        # matching.  Normalize them without inventing a scheme.
        return url.strip().rstrip("/").lower()

    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    try:
        port = parsed.port
    except ValueError:
        port = None

    netloc = host
    if port is not None and port != _DEFAULT_PORTS.get(scheme):
        netloc = f"{host}:{port}"

    path = urllib.parse.unquote(parsed.path or "/")
    path = re.sub(r"/+", "/", path)
    if not path.startswith("/"):
        path = "/" + path
    path = path.rstrip("/")

    return urllib.parse.urlunsplit((scheme, netloc, path, "", ""))


def _host_and_path(url: str) -> tuple[str, str]:
    parsed = urllib.parse.urlsplit(url)
    return ((parsed.hostname or "").lower(), (parsed.path or "").rstrip("/"))


@dataclass(frozen=True)
class SourceIdentity:
    """The established identity of the source of a candidate.

    ``url`` is the trusted source location.  For index candidates it is the
    configured index location that served the response, not the artifact URL
    and not the redirect target.  ``response_url`` and ``artifact_url`` are
    kept for diagnostics and auditing.
    """

    kind: str
    url: str
    requested_url: str | None = None
    response_url: str | None = None
    artifact_url: str | None = None
    redirected: bool = False

    @property
    def identity(self) -> str:
        return _normalize_source_url(self.url)

    @property
    def hostname(self) -> str:
        return urllib.parse.urlsplit(self.url).hostname or ""

    @property
    def is_local(self) -> bool:
        return self.kind == "local" or urllib.parse.urlsplit(self.url).scheme == "file"

    def matches(self, allowed: str) -> bool:
        """Return whether this source is at or below ``allowed``."""
        allowed = allowed.strip()
        if not allowed:
            return False

        identity = self.identity
        if _GLOB_CHARS.intersection(allowed):
            candidates = {identity, self.url, self.hostname}
            if any(fnmatch.fnmatchcase(candidate, allowed) for candidate in candidates):
                return True
            allowed_norm = _normalize_source_url(allowed)
            return bool(allowed_norm) and (
                identity == allowed_norm
                or identity.startswith(allowed_norm.rstrip("/") + "/")
            )

        allowed_norm = _normalize_source_url(allowed)
        if allowed_norm and (
            identity == allowed_norm
            or identity.startswith(allowed_norm.rstrip("/") + "/")
        ):
            return True

        # Allow bare hosts and host/path patterns, e.g. "example.com" or
        # "example.com/simple".
        allowed_host, _ = _host_and_path(allowed)
        if not allowed_host and "/" not in allowed:
            if self.hostname.lower() == allowed.lower():
                return True
            if allowed.startswith("*.") and self.hostname.lower().endswith(
                allowed[1:].lower()
            ):
                return True
        if "/" in allowed and not urllib.parse.urlsplit(allowed).scheme:
            allowed_host, allowed_path = allowed.split("/", 1)
            host, path = _host_and_path(self.url)
            if host == allowed_host.lower() and (
                path == "/" + allowed_path.rstrip("/")
                or path.startswith("/" + allowed_path.rstrip("/") + "/")
            ):
                return True
        return False

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {"kind": self.kind, "url": self.url}
        if self.requested_url is not None:
            result["requested_url"] = self.requested_url
        if self.response_url is not None:
            result["response_url"] = self.response_url
        if self.artifact_url is not None:
            result["artifact_url"] = self.artifact_url
        if self.redirected:
            result["redirected"] = True
        return result

    def __str__(self) -> str:
        return self.identity

    @classmethod
    def from_url(
        cls,
        url: str,
        *,
        kind: str = "index",
        response_url: str | None = None,
    ) -> SourceIdentity:
        return cls(
            kind=kind,
            url=url,
            requested_url=url,
            response_url=response_url or url,
        )


# Backwards/forwards friendly aliases for library callers.
IndexIdentity = SourceIdentity
SourceEvidence = SourceIdentity


def _iter_hash_pairs(value: Any) -> Iterable[tuple[str, str]]:
    if value is None:
        return
    if isinstance(value, Hashes):
        allowed = getattr(value, "_allowed", {})
        for name, digests in allowed.items():
            for digest in digests:
                yield name, digest
        return
    if isinstance(value, str):
        match = _HASH_STRING_RE.match(value.strip())
        if match:
            yield match.group("name"), match.group("value")
        return
    if isinstance(value, Mapping):
        for name, digests in value.items():
            if isinstance(digests, str):
                yield str(name), digests
            else:
                for digest in digests:
                    yield str(name), str(digest)
        return
    for item in value:
        yield from _iter_hash_pairs(item)


def _parse_hash_options(value: Any) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    for name, digest in _iter_hash_pairs(value):
        name = name.lower()
        if name not in {"sha256", "sha384", "sha512", "sha224", "sha1", "md5"}:
            raise ConfigurationError(
                f"Package source policy uses an unsupported hash algorithm: {name}"
            )
        result.setdefault(name, []).append(digest.lower())
    for digests in result.values():
        digests.sort()
    return result


def _coerce_bool(value: Any, *, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"1", "true", "yes", "on", "allow", "allowed"}:
            return True
        if lowered in {"0", "false", "no", "off", "deny", "denied"}:
            return False
    return bool(value)


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return [str(item) for item in value]


class PackageSourceRule:
    """Allowed sources for one normalized project name."""

    def __init__(  # noqa: PLR0913
        self,
        *,
        name: str | None = None,
        indexes: Iterable[str] | None = None,
        allowed_indexes: Iterable[str] | None = None,
        index_urls: Iterable[str] | None = None,
        allowed_sources: Iterable[str] | None = None,
        allow_all_indexes: bool = False,
        allow_index: bool | None = None,
        direct: bool | None = None,
        allow_direct: bool | None = None,
        allow_direct_urls: bool | None = None,
        allow_direct_reference: bool | None = None,
        local: bool | None = None,
        allow_local: bool | None = None,
        allow_local_artifacts: bool | None = None,
        allow_local_files: bool | None = None,
        vcs: bool | None = None,
        allow_vcs: bool | None = None,
        hashes: Any = None,
        hash: Any = None,
        allowed_hashes: Any = None,
        required_hashes: Any = None,
        require_hashes: bool = False,
        require_hash: bool | None = None,
        allow_find_links: bool | None = None,
        allow_unknown_source: bool = False,
        index_aliases: Mapping[str, str] | None = None,
    ) -> None:
        self.name = _policy_name(name)

        indexes_specified = any(
            value is not None
            for value in (indexes, allowed_indexes, index_urls, allowed_sources)
        )
        resolved_indexes: list[str] = []
        for value in (indexes, allowed_indexes, index_urls, allowed_sources):
            resolved_indexes.extend(_as_list(value))
        aliases = dict(_DEFAULT_INDEX_ALIASES)
        aliases.update(index_aliases or {})
        if aliases:
            expanded: list[str] = []
            for value in resolved_indexes:
                expanded.append(aliases.get(value, value))
            resolved_indexes = expanded
        self.indexes = tuple(dict.fromkeys(resolved_indexes))

        self.allow_all_indexes = allow_all_indexes
        if allow_index is None and not indexes_specified:
            # A rule that only constrains direct/local/hash behaviour still
            # applies to all configured indexes.  ``deny_all`` passes an
            # explicit empty list to keep the fail-closed default.
            self.allow_all_indexes = True
        if allow_index is not None and not resolved_indexes and not allow_all_indexes:
            self.allow_all_indexes = bool(allow_index)

        direct_value = next(
            (
                v
                for v in (
                    direct,
                    allow_direct,
                    allow_direct_urls,
                    allow_direct_reference,
                )
                if v is not None
            ),
            False,
        )
        local_value = next(
            (
                v
                for v in (
                    local,
                    allow_local,
                    allow_local_artifacts,
                    allow_local_files,
                )
                if v is not None
            ),
            False,
        )
        vcs_value = next(
            (v for v in (vcs, allow_vcs) if v is not None),
            False,
        )
        self.allow_direct = _coerce_bool(direct_value)
        self.allow_local = _coerce_bool(local_value)
        self.allow_vcs = _coerce_bool(vcs_value)
        self.allow_find_links = _coerce_bool(allow_find_links, default=self.allow_local)
        self.allow_unknown_source = _coerce_bool(allow_unknown_source)

        hash_value = next(
            (
                value
                for value in (hashes, hash, allowed_hashes, required_hashes)
                if value is not None
            ),
            None,
        )
        self.hash_options = _parse_hash_options(hash_value)
        if require_hash is not None:
            self.require_hashes = _coerce_bool(require_hash)
        else:
            self.require_hashes = _coerce_bool(require_hashes) or bool(
                self.hash_options
            )

    @classmethod
    def deny_all(cls, *, name: str | None = None) -> PackageSourceRule:
        return cls(name=name, indexes=[])

    @classmethod
    def allow_all(cls, *, name: str | None = None) -> PackageSourceRule:
        return cls(
            name=name,
            allow_all_indexes=True,
            allow_direct=True,
            allow_local=True,
            allow_vcs=True,
            allow_find_links=True,
            allow_unknown_source=True,
        )

    @property
    def hashes(self) -> Hashes:
        return Hashes(self.hash_options)

    @property
    def allowed_indexes(self) -> tuple[str, ...]:
        return self.indexes

    @property
    def allowed_hashes(self) -> dict[str, list[str]]:
        return {name: list(digests) for name, digests in self.hash_options.items()}

    @property
    def requires_hash_evidence(self) -> bool:
        return bool(self.hash_options) or self.require_hashes

    def allows_index(self, source: SourceIdentity) -> bool:
        if self.allow_all_indexes:
            return True
        return any(source.matches(allowed) for allowed in self.indexes)

    def allows_hashes(self, link: Link) -> bool:
        if self.hash_options:
            if link.is_hash_allowed(self.hashes):
                return True
            # A local artifact may legitimately not carry a URL fragment.  Hash
            # the bytes (without executing anything) before rejecting it.
            if link.is_file and os.path.isfile(link.file_path):
                for algorithm, digests in self.hash_options.items():
                    try:
                        digest = hashlib.new(algorithm)
                    except (TypeError, ValueError):
                        continue
                    try:
                        with open(link.file_path, "rb") as file:
                            for chunk in iter(lambda: file.read(1024 * 1024), b""):
                                digest.update(chunk)
                    except OSError:
                        continue
                    if digest.hexdigest() in digests:
                        return True
            return False
        if self.require_hashes:
            return link.has_hash
        return True

    def evaluate(self, source: SourceIdentity, link: Link) -> tuple[bool, str]:
        kind = source.kind
        local_override = source.is_local and self.allow_local
        if kind == "index":
            if not (local_override or self.allows_index(source)):
                return (
                    False,
                    f"index identity {source.identity!r} is not allowed",
                )
        elif kind == "find-links":
            if not (
                local_override or self.allow_find_links or self.allows_index(source)
            ):
                return (
                    False,
                    f"find-links identity {source.identity!r} is not allowed",
                )
        elif kind == "local":
            if not self.allow_local:
                return (False, "local artifacts are not allowed")
        elif kind == "vcs":
            if not self.allow_vcs:
                return (False, "VCS artifacts are not allowed")
        elif kind == "direct":
            if not self.allow_direct:
                return (False, "direct URL artifacts are not allowed")
        else:
            if not self.allow_unknown_source:
                return (
                    False,
                    "the candidate's source could not be established "
                    "(no trusted index response, direct URL, or local artifact)",
                )

        if not self.allows_hashes(link):
            if self.hash_options:
                expected = ", ".join(
                    f"{name}:{digest}"
                    for name, digests in sorted(self.hash_options.items())
                    for digest in digests
                )
                return (
                    False,
                    "artifact hash does not match the required policy hashes "
                    f"({expected})",
                )
            return (
                False,
                "artifact is not hash-pinned but the policy requires hashes",
            )
        return (True, "allowed")

    def allows(self, source: SourceIdentity, link: Link | None = None) -> bool:
        if link is None:
            if source.kind == "index":
                return self.allows_index(source)
            if source.kind == "find-links":
                return self.allow_find_links or self.allows_index(source)
            if source.kind == "local":
                return self.allow_local
            if source.kind == "vcs":
                return self.allow_vcs
            if source.kind == "direct":
                return self.allow_direct
            return self.allow_unknown_source
        return self.evaluate(source, link)[0]

    def describe(self) -> str:
        parts: list[str] = []
        if self.allow_all_indexes:
            parts.append("indexes=any")
        elif self.indexes:
            parts.append(
                "indexes="
                + ", ".join(_normalize_source_url(index) for index in self.indexes)
            )
        else:
            parts.append("indexes=none")
        parts.append(f"direct={'yes' if self.allow_direct else 'no'}")
        parts.append(f"local={'yes' if self.allow_local else 'no'}")
        parts.append(f"vcs={'yes' if self.allow_vcs else 'no'}")
        if self.hash_options:
            parts.append(
                "hashes="
                + ", ".join(
                    f"{name}:{digest}"
                    for name, digests in sorted(self.hash_options.items())
                    for digest in digests
                )
            )
        elif self.require_hashes:
            parts.append("hashes=required")
        return ", ".join(parts)


# Familiar aliases.
SourceRule = PackageSourceRule
SourcePolicyRule = PackageSourceRule
PackageProvenance = SourceIdentity


@dataclass(frozen=True)
class SourceDecision:
    allowed: bool
    reason: str
    package_name: str | None
    source: SourceIdentity
    link: Link | None = None
    rule: PackageSourceRule | None = None

    def format_for_log(self) -> str:
        package = self.package_name or "<unknown>"
        return (
            f"{package}: {self.reason} "
            f"(source={self.source.identity or '<unknown>'}, link={self.link})"
        )


SourcePolicyDecision = SourceDecision


def source_identity_for_link(link: Link | None) -> SourceIdentity:
    """Infer source evidence from a link when the collector did not attach it."""
    if link is None:
        return SourceIdentity("unknown", "")

    attached = getattr(link, "source", None)
    if attached is not None:
        return attached

    if link.is_vcs:
        return SourceIdentity("vcs", link.url)

    if link.is_file:
        return SourceIdentity("local", link.url)

    # Links parsed from a simple index response carry the response URL.  This
    # is still tied to the configured location by the collector; when only a
    # Link is available (library callers, legacy paths), the page URL is the
    # best established evidence.
    comes_from = link.comes_from or ""
    comes_from_scheme = urllib.parse.urlsplit(comes_from).scheme.lower()
    if comes_from_scheme in {"http", "https", "file"}:
        return SourceIdentity(
            "index",
            comes_from,
            requested_url=comes_from,
            response_url=comes_from,
            artifact_url=link.url,
        )
    if comes_from:
        return SourceIdentity("unknown", comes_from, artifact_url=link.url)

    return SourceIdentity("direct", link.url, artifact_url=link.url)


def project_name_from_link(link: Link | None) -> str | None:
    """Return the canonical project name encoded in an artifact filename."""
    if link is None:
        return None
    if link.egg_fragment:
        return canonicalize_name(link.egg_fragment)
    try:
        if link.is_wheel:
            return canonicalize_name(parse_wheel_filename(link.filename)[0])
        return canonicalize_name(parse_sdist_filename(link.filename)[0])
    except (InvalidWheelFilename, InvalidSdistFilename, ValueError):
        return None


class PackageSourcePolicy:
    """A mapping from normalized project names to allowed source identities.

    An instance with no configured rules is permissive and preserves pip's
    historical behaviour.  Once a policy is configured, names without an
    explicit rule use ``default`` -- by default a deny-all rule.  This makes
    the policy fail closed for transitive dependencies and extras instead of
    silently falling back to every configured index.
    """

    def __init__(
        self,
        packages: Mapping[str, PackageSourceRule | Mapping[str, Any]] | None = None,
        *,
        default: PackageSourceRule | Mapping[str, Any] | str | None = None,
        index_aliases: Mapping[str, str] | None = None,
        enabled: bool | None = None,
        rules: Mapping[str, PackageSourceRule | Mapping[str, Any]] | None = None,
        package_rules: Mapping[str, PackageSourceRule | Mapping[str, Any]]
        | None = None,
    ) -> None:
        if packages is None:
            packages = rules if rules is not None else package_rules
        self.index_aliases = dict(_DEFAULT_INDEX_ALIASES)
        self.index_aliases.update(index_aliases or {})
        self._packages: dict[str, PackageSourceRule] = {}
        self._permissive = False

        if enabled is False:
            self._permissive = True
            self.default = PackageSourceRule.allow_all()
        else:
            for raw_name, raw_rule in (packages or {}).items():
                name = canonicalize_name(raw_name)
                self._packages[name] = self._make_rule(raw_rule, name=name)
            self.default = self._make_rule(default, name=None)

            if enabled is None:
                enabled = bool(self._packages) or default is not None
            if not enabled:
                self._permissive = True
                self.default = PackageSourceRule.allow_all()
            elif default is None:
                self.default = PackageSourceRule.deny_all()

        if self._permissive:
            self.default = PackageSourceRule.allow_all()

    def _make_rule(
        self,
        value: PackageSourceRule | Mapping[str, Any] | str | None,
        *,
        name: str | None,
    ) -> PackageSourceRule:
        if value is None:
            return PackageSourceRule.deny_all(name=name)
        if isinstance(value, PackageSourceRule):
            return value
        if isinstance(value, bool):
            return (
                PackageSourceRule.allow_all(name=name)
                if value
                else PackageSourceRule.deny_all(name=name)
            )
        if isinstance(value, str):
            lowered = value.strip().lower()
            if lowered in {"allow", "permissive", "all"}:
                return PackageSourceRule.allow_all(name=name)
            if lowered in {"deny", "strict", "none"}:
                return PackageSourceRule.deny_all(name=name)
            return PackageSourceRule(
                name=name,
                indexes=[value],
                index_aliases=self.index_aliases,
            )
        if not isinstance(value, Mapping):
            raise ConfigurationError(
                f"Invalid package source policy rule for {name or '<default>'}: "
                f"{value!r}"
            )

        data = dict(value)
        data.pop("name", None)
        data.pop("package", None)
        data.pop("description", None)
        data.pop("comment", None)
        if not data:
            return PackageSourceRule.deny_all(name=name)
        rule = PackageSourceRule(
            name=name,
            index_aliases=self.index_aliases,
            indexes=data.pop("indexes", None),
            allowed_indexes=data.pop(
                "allowed_indexes", data.pop("allowed-indexes", None)
            ),
            index_urls=data.pop("index_urls", data.pop("index-urls", None)),
            allowed_sources=data.pop(
                "allowed_sources", data.pop("allowed-sources", None)
            ),
            allow_all_indexes=_coerce_bool(
                data.pop(
                    "allow_all_indexes",
                    data.pop(
                        "allow-all-indexes",
                        data.pop(
                            "any_index",
                            data.pop(
                                "allow_all_index", data.pop("allow-all-index", False)
                            ),
                        ),
                    ),
                )
            ),
            allow_index=data.pop("allow_index", None),
            direct=data.pop("direct", None),
            allow_direct=data.pop("allow_direct", data.pop("allow-direct", None)),
            allow_direct_urls=data.pop(
                "allow_direct_urls", data.pop("allow-direct-urls", None)
            ),
            allow_direct_reference=data.pop("allow_direct_reference", None),
            local=data.pop("local", None),
            allow_local=data.pop("allow_local", data.pop("allow-local", None)),
            allow_local_artifacts=data.pop(
                "allow_local_artifacts", data.pop("allow-local-artifacts", None)
            ),
            allow_local_files=data.pop(
                "allow_local_files", data.pop("allow-local-files", None)
            ),
            vcs=data.pop("vcs", None),
            allow_vcs=data.pop("allow_vcs", data.pop("allow-vcs", None)),
            hashes=data.pop("hashes", data.pop("allowed_hashes", None)),
            hash=data.pop("hash", None),
            allowed_hashes=data.pop("allowed-hashes", None),
            required_hashes=data.pop(
                "required_hashes", data.pop("required-hashes", None)
            ),
            require_hashes=_coerce_bool(
                data.pop(
                    "require_hashes",
                    data.pop("require-hashes", data.pop("require-hash", False)),
                )
            ),
            require_hash=data.pop("require_hash", None),
            allow_find_links=data.pop(
                "allow_find_links", data.pop("allow-find-links", None)
            ),
            allow_unknown_source=_coerce_bool(
                data.pop(
                    "allow_unknown_source",
                    data.pop(
                        "allow-unknown-source",
                        data.pop("allow_unknown", False),
                    ),
                )
            ),
        )
        if data:
            unknown = ", ".join(sorted(data))
            raise ConfigurationError(
                f"Unknown package source policy option(s) for "
                f"{name or '<default>'}: {unknown}"
            )
        return rule

    @classmethod
    def permissive(cls) -> PackageSourcePolicy:
        return cls(enabled=False)

    @classmethod
    def from_dict(  # noqa: PLR0912
        cls, data: Mapping[str, Any]
    ) -> PackageSourcePolicy:
        config = dict(data)

        # Accept a ``policy``/``source_policy`` wrapper.
        for wrapper in (
            "policy",
            "source_policy",
            "source-policy",
            "package_source_policy",
            "package-source-policy",
        ):
            nested = config.get(wrapper)
            if isinstance(nested, Mapping):
                merged = dict(nested)
                for key, value in config.items():
                    if key != wrapper:
                        merged.setdefault(key, value)
                config = merged
                break

        raw_indexes = config.pop("indexes", None)
        global_rule: dict[str, Any] = {}
        if isinstance(raw_indexes, Mapping):
            aliases: Any = raw_indexes
        else:
            aliases = config.pop("index_aliases", config.pop("index-aliases", {}))
            if raw_indexes is not None:
                global_rule["indexes"] = raw_indexes
        index_aliases: dict[str, str] = {}
        if isinstance(aliases, Mapping):
            for key, value in aliases.items():
                if isinstance(value, Mapping):
                    value = value.get("url") or value.get("index_url")
                if value is not None:
                    index_aliases[str(key)] = str(value)

        rule_keys = {
            "allowed_indexes",
            "index_urls",
            "allowed_sources",
            "allowed-indexes",
            "index-urls",
            "allow_all_indexes",
            "allow_all_index",
            "allow-all-indexes",
            "allow-all-index",
            "any_index",
            "allow_index",
            "direct",
            "allow_direct",
            "allow_direct_urls",
            "allow_direct_reference",
            "allow-direct",
            "local",
            "allow_local",
            "allow_local_artifacts",
            "allow-local-artifacts",
            "allow_local_files",
            "allow-local-files",
            "allow-local",
            "vcs",
            "allow_vcs",
            "allow-vcs",
            "hashes",
            "hash",
            "allowed_hashes",
            "allowed-hashes",
            "required_hashes",
            "required-hashes",
            "require_hashes",
            "require_hash",
            "require-hashes",
            "require-hash",
            "allow_find_links",
            "allow_unknown_source",
            "allow_unknown",
        }
        for key in list(config):
            if key in rule_keys:
                global_rule[key] = config.pop(key)

        packages = config.pop(
            "packages",
            config.pop(
                "package",
                config.pop("rules", config.pop("package_rules", {})),
            ),
        )
        if packages is None:
            packages = {}
        if isinstance(packages, Sequence) and not isinstance(
            packages, (str, bytes, bytearray)
        ):
            converted: dict[str, Any] = {}
            for entry in packages:
                if not isinstance(entry, Mapping):
                    raise ConfigurationError(
                        "Each package source policy entry must be a mapping"
                    )
                entry = dict(entry)
                name = entry.pop("name", entry.pop("package", None))
                if not name:
                    raise ConfigurationError(
                        "Package source policy entries in a list must have a name"
                    )
                converted[str(name)] = entry
            packages = converted
        if not isinstance(packages, Mapping):
            raise ConfigurationError("'packages' must be a mapping of names to rules")

        default: Any = config.pop(
            "default",
            config.pop("default_policy", config.pop("default-policy", None)),
        )
        if global_rule:
            if isinstance(default, Mapping):
                default = {**global_rule, **default}
            elif default is None:
                default = global_rule
        allow_unknown = config.pop(
            "allow_unknown",
            config.pop("allow_unlisted", None),
        )
        if allow_unknown is not None:
            setting = _coerce_bool(allow_unknown)
            if isinstance(default, Mapping):
                default = {**default, "allow_unknown_source": setting}
            elif default is None:
                default = {"allow_unknown_source": setting}
            elif not setting:
                default = "deny"

        # Remaining top-level keys are package names, unless they are known
        # configuration switches.
        enabled = config.pop("enabled", None)
        if config:
            unknown_switches = {"version", "name", "description", "comment"}
            for key in list(config):
                if key in unknown_switches:
                    del config[key]
            packages = {**config, **packages}

        return cls(
            packages=packages,
            default=default,
            index_aliases=index_aliases,
            enabled=_coerce_bool(enabled) if enabled is not None else None,
        )

    @classmethod
    def from_file(cls, path: str | os.PathLike[str]) -> PackageSourcePolicy:
        path = os.fspath(path)
        try:
            raw = open(path, "rb").read()
        except OSError as exc:
            raise ConfigurationError(
                f"Could not read package source policy file {path!r}: {exc}"
            ) from exc

        try:
            text = raw.decode("utf-8")
            if path.lower().endswith(".json") or text.lstrip().startswith("{"):
                data = json.loads(text)
            else:
                try:
                    import tomllib
                except ImportError:  # pragma: no cover - Python < 3.11
                    from pip._vendor import tomli as tomllib  # type: ignore[no-redef]
                data = tomllib.loads(text)
        except Exception as exc:
            raise ConfigurationError(
                f"Could not parse package source policy file {path!r}: {exc}"
            ) from exc

        if not isinstance(data, Mapping):
            raise ConfigurationError(
                f"Package source policy file {path!r} must contain a mapping"
            )
        return cls.from_dict(data)

    from_path = from_file
    from_config_file = from_file

    @classmethod
    def from_json(cls, value: str) -> PackageSourcePolicy:
        try:
            data = json.loads(value)
        except Exception as exc:
            raise ConfigurationError(
                f"Could not parse package source policy JSON: {exc}"
            ) from exc
        if not isinstance(data, Mapping):
            raise ConfigurationError("Package source policy JSON must be an object")
        return cls.from_dict(data)

    @classmethod
    def from_toml(cls, value: str) -> PackageSourcePolicy:
        try:
            import tomllib
        except ImportError:  # pragma: no cover - Python < 3.11
            from pip._vendor import tomli as tomllib  # type: ignore[no-redef]
        try:
            data = tomllib.loads(value)
        except Exception as exc:
            raise ConfigurationError(
                f"Could not parse package source policy TOML: {exc}"
            ) from exc
        return cls.from_dict(data)

    @property
    def enabled(self) -> bool:
        return not self._permissive

    @property
    def is_enabled(self) -> bool:
        return self.enabled

    @property
    def is_permissive(self) -> bool:
        return self._permissive

    @property
    def packages(self) -> Mapping[str, PackageSourceRule]:
        return self._packages

    @property
    def rules(self) -> Mapping[str, PackageSourceRule]:
        return self._packages

    @property
    def default_policy(self) -> PackageSourceRule:
        return self.default

    def rule_for(self, name: str | None) -> PackageSourceRule:
        if self._permissive:
            return self.default
        canonical = _policy_name(name)
        if canonical is not None and canonical in self._packages:
            return self._packages[canonical]
        if canonical is not None:
            for pattern, rule in self._packages.items():
                if _GLOB_CHARS.intersection(pattern) and fnmatch.fnmatchcase(
                    canonical, pattern
                ):
                    return rule
        return self.default

    # Conventional aliases used by callers.
    get_rule = rule_for

    def check_link(
        self,
        link: Link | None,
        name: str | None = None,
        *,
        source: SourceIdentity | None = None,
        requirement: Any = None,
    ) -> SourceDecision:
        if self._permissive:
            source = source or source_identity_for_link(link)
            return SourceDecision(
                True, "source policy is not configured", name, source, link, None
            )

        canonical = _policy_name(name)
        source = source or source_identity_for_link(link)
        rule = self.rule_for(canonical)
        allowed, reason = (
            rule.evaluate(source, link)
            if link is not None
            else (
                rule.allow_unknown_source,
                "candidate link is missing",
            )
        )
        return SourceDecision(
            allowed=allowed,
            reason=reason,
            package_name=canonical,
            source=source,
            link=link,
            rule=rule,
        )

    # Alias used by some library integrations.
    evaluate = check_link

    def allows_link(
        self,
        link: Link | None,
        name: str | None = None,
        *,
        source: SourceIdentity | None = None,
    ) -> bool:
        return self.check_link(link, name, source=source).allowed

    is_allowed = allows_link

    def enforce_link(
        self,
        link: Link | None,
        name: str | None = None,
        *,
        source: SourceIdentity | None = None,
        requirement: Any = None,
    ) -> SourceDecision:
        decision = self.check_link(link, name, source=source, requirement=requirement)
        if decision.allowed:
            return decision

        package = decision.package_name or "<unknown>"
        source_text = decision.source.identity or "<unknown>"
        requirement_text = ""
        if requirement is not None:
            requirement_text = f" (required as {requirement})"
        elif link is not None:
            requirement_text = f" (candidate {link})"
        raise PackageSourcePolicyError(
            f"Package source policy rejected {package!r} from "
            f"source {source_text!r}: {decision.reason}.{requirement_text}\n"
            f"Allowed sources for {package!r}: "
            f"{decision.rule.describe() if decision.rule else '<none>'}.",
            package_name=package,
            requirement=str(requirement) if requirement is not None else None,
            link=str(link) if link is not None else None,
            source=source_text,
            allowed=decision.rule.describe() if decision.rule else None,
            reason=decision.reason,
        )

    # Convenience spelling.
    check = enforce_link

    def describe(self) -> str:
        if self._permissive:
            return "package source policy: disabled (all sources allowed)"
        rules = "; ".join(
            f"{name}: {rule.describe()}"
            for name, rule in sorted(self._packages.items())
        )
        return f"package source policy: default={self.default.describe()}" + (
            f"; {rules}" if rules else ""
        )


# Short and descriptive aliases for the public-in-pip library surface.
SourcePolicy = PackageSourcePolicy
PackageProvenancePolicy = PackageSourcePolicy
ProvenancePolicy = PackageSourcePolicy


def load_source_policy(
    path: str | os.PathLike[str] | None,
) -> PackageSourcePolicy | None:
    """Load a policy file, or return ``None`` when no policy is configured."""
    if path is None:
        return None
    # Be tolerant of option mocks/objects used by library callers; only real
    # filesystem paths can carry a policy.
    if not isinstance(path, (str, os.PathLike)):
        return None
    return PackageSourcePolicy.from_file(os.fspath(path))


def load_package_source_policy(
    path: str | os.PathLike[str] | None,
) -> PackageSourcePolicy | None:
    return load_source_policy(path)


def load_policy(
    path: str | os.PathLike[str] | None,
) -> PackageSourcePolicy | None:
    return load_source_policy(path)


def parse_source_policy(data: Mapping[str, Any]) -> PackageSourcePolicy:
    return PackageSourcePolicy.from_dict(data)


def coerce_source_policy(
    value: PackageSourcePolicy | Mapping[str, Any] | None,
) -> PackageSourcePolicy | None:
    """Normalize the policy forms accepted by pip's integration points."""
    if value is None or isinstance(value, PackageSourcePolicy):
        return value
    if isinstance(value, Mapping):
        return PackageSourcePolicy.from_dict(value)
    raise ConfigurationError(f"Invalid package source policy object: {value!r}")


__all__ = [
    "IndexIdentity",
    "PackageProvenance",
    "PackageProvenancePolicy",
    "PackageSourcePolicy",
    "PackageSourceRule",
    "ProvenancePolicy",
    "SourceDecision",
    "SourceEvidence",
    "SourceIdentity",
    "SourcePolicy",
    "SourcePolicyDecision",
    "SourcePolicyRule",
    "SourceRule",
    "coerce_source_policy",
    "load_package_source_policy",
    "load_policy",
    "load_source_policy",
    "parse_source_policy",
    "project_name_from_link",
    "source_identity_for_link",
]
