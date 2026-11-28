from __future__ import annotations

import json
from pathlib import Path

from pip._vendor.packaging.utils import canonicalize_name

from pip._internal.index.collector import LinkCollector
from pip._internal.index.package_finder import PackageFinder
from pip._internal.models.link import Link
from pip._internal.models.search_scope import SearchScope
from pip._internal.models.selection_prefs import SelectionPreferences
from pip._internal.models.source_policy import (
    PackageSourcePolicy,
    SourceIdentity,
    load_source_policy,
)
from pip._internal.req.constructors import install_req_from_line


class _FakeResponse:
    def __init__(
        self,
        url: str,
        text: str,
        *,
        from_cache: bool = False,
        content_type: str = "text/html; charset=utf-8",
    ) -> None:
        self.url = url
        self.content = text.encode()
        self.headers = {"Content-Type": content_type}
        self.status_code = 200
        self.reason = "OK"
        self.from_cache = from_cache

        class _Request:
            method = "GET"

        self.request = _Request()


class _FakeIndexSession:
    refresh_package = set()
    pip_proxy = None
    pip_no_proxy_env = False
    pip_trusted_origins = []
    verify = True
    cert = None

    def __init__(self, pages: dict[str, str]) -> None:
        self.pages = pages
        self.requests: list[str] = []

    def is_secure_origin(self, link: Link) -> bool:
        return True

    def head(self, url: str, allow_redirects: bool = True, **kwargs: object):
        return self.get(url)

    def get(self, url: str, headers: object = None, **kwargs: object):
        self.requests.append(url)
        return _FakeResponse(url, self.pages[url])


def _page(*links: str) -> str:
    anchors = "".join(f'<a href="{link}">link</a>' for link in links)
    return f"<html><body>{anchors}</body></html>"


def _finder(
    pages: dict[str, str],
    *,
    index_urls: list[str],
    policy: PackageSourcePolicy,
    find_links: list[str] | None = None,
) -> tuple[PackageFinder, _FakeIndexSession]:
    session = _FakeIndexSession(pages)
    collector = LinkCollector(
        session=session,
        search_scope=SearchScope(
            find_links=find_links or [],
            index_urls=index_urls,
            no_index=False,
        ),
    )
    finder = PackageFinder.create(
        link_collector=collector,
        selection_prefs=SelectionPreferences(allow_yanked=True),
        source_policy=policy,
    )
    return finder, session


def test_policy_names_are_canonicalized_and_aliases_work() -> None:
    policy = PackageSourcePolicy.from_dict(
        {
            "packages": {
                "Company.Pkg": {
                    "allowed_indexes": ["internal"],
                    "allow_direct_urls": True,
                    "allow_local_artifacts": True,
                    "require_hashes": True,
                }
            },
            "indexes": {"internal": "https://packages.example/simple/"},
        }
    )

    assert policy.enabled
    assert policy.rule_for("company_pkg") is policy.rule_for("COMPANY-PKG")
    assert policy.rule_for("company_pkg").allow_direct
    assert policy.rule_for("company_pkg").allow_local
    assert policy.rule_for("company_pkg").require_hashes
    assert policy.rule_for("company_pkg").indexes == (
        "https://packages.example/simple/",
    )


def test_index_policy_blocks_extra_index_higher_version() -> None:
    internal = "https://internal.example/simple/"
    public = "https://pypi.org/simple/"
    pages = {
        internal + "company-pkg/": _page(
            "https://cdn.internal.example/Company_Pkg-1.0-py3-none-any.whl"
        ),
        public + "company-pkg/": _page(
            "https://files.pythonhosted.org/company_pkg-99.0-py3-none-any.whl"
        ),
    }
    policy = PackageSourcePolicy.from_dict(
        {"packages": {"company_pkg": {"indexes": [internal]}}}
    )
    finder, _ = _finder(pages, index_urls=[internal, public], policy=policy)

    candidates = finder.find_all_candidates("Company_Pkg")
    assert [str(candidate.version) for candidate in candidates] == ["1.0"]
    candidate = candidates[0]
    assert candidate.link.source is not None
    assert candidate.link.source.kind == "index"
    assert (
        candidate.link.source.identity == "https://internal.example/simple/company-pkg"
    )
    assert finder.source_policy_skipped_reasons()


def test_redirect_and_cdn_artifact_keep_configured_index_identity() -> None:
    requested = "https://internal.example/simple/"
    page = requested + "company-pkg/"
    redirected = "https://mirror.example/simple/company-pkg/"
    artifact = "https://cdn.example.net/files/company_pkg-1.0-py3-none-any.whl"

    session = _FakeIndexSession({page: _page(artifact)})
    # Simulate a simple index redirect to another host.
    original_get = session.get

    def redirecting_get(url: str, headers: object = None, **kwargs: object):
        response = original_get(url, headers, **kwargs)
        response.url = redirected
        return response

    session.get = redirecting_get  # type: ignore[method-assign]
    collector = LinkCollector(
        session=session,
        search_scope=SearchScope([], [requested], False),
    )
    policy = PackageSourcePolicy.from_dict(
        {"packages": {"company-pkg": {"indexes": [requested]}}}
    )
    finder = PackageFinder.create(
        link_collector=collector,
        selection_prefs=SelectionPreferences(allow_yanked=True),
        source_policy=policy,
    )

    candidate = finder.find_best_candidate("company_pkg").best_candidate
    assert candidate is not None
    source = candidate.link.source
    assert source is not None
    # The CDN URL is the artifact location, not the source identity.
    assert source.url == page
    assert source.identity == "https://internal.example/simple/company-pkg"
    assert source.response_url == redirected
    assert source.artifact_url == artifact
    assert source.redirected


def test_http_cache_hit_keeps_configured_index_identity() -> None:
    internal = "https://internal.example/simple/"
    page = internal + "company-pkg/"
    pages = {page: _page("https://cdn.example/company_pkg-1.0-py3-none-any.whl")}
    session = _FakeIndexSession(pages)
    original_get = session.get

    def cached_get(url: str, headers: object = None, **kwargs: object):
        response = original_get(url, headers, **kwargs)
        response.from_cache = True
        return response

    session.get = cached_get  # type: ignore[method-assign]
    collector = LinkCollector(
        session=session,
        search_scope=SearchScope([], [internal], False),
    )
    policy = PackageSourcePolicy.from_dict(
        {"packages": {"company-pkg": {"indexes": [internal]}}}
    )
    finder = PackageFinder.create(
        link_collector=collector,
        selection_prefs=SelectionPreferences(allow_yanked=True),
        source_policy=policy,
    )
    candidate = finder.find_best_candidate("company-pkg").best_candidate
    assert candidate is not None
    assert candidate.source_identity is not None
    assert candidate.source_identity.identity == (
        "https://internal.example/simple/company-pkg"
    )


def test_name_variant_and_wheel_metadata_mismatch_do_not_escape_policy() -> None:
    internal = "https://internal.example/simple/"
    page = internal + "company-pkg/"
    pages = {
        page: _page(
            # Different spelling is fine: PEP 503 normalization applies.
            "https://cdn.example/Company_Pkg-1.0-py3-none-any.whl",
            # A different project cannot borrow company-pkg's policy.
            "https://cdn.example/other-9.0-py3-none-any.whl",
        )
    }
    policy = PackageSourcePolicy.from_dict(
        {"packages": {"company-pkg": {"indexes": [internal]}}}
    )
    finder, _ = _finder(pages, index_urls=[internal], policy=policy)

    candidates = finder.find_all_candidates("company.pkg")
    assert [(canonicalize_name(c.name), str(c.version)) for c in candidates] == [
        ("company-pkg", "1.0")
    ]


def test_direct_local_and_vcs_are_separate_policy_switches(tmp_path: Path) -> None:
    policy = PackageSourcePolicy.from_dict(
        {
            "packages": {
                "company-pkg": {
                    "indexes": ["https://internal.example/simple/"],
                    "direct": False,
                    "local": False,
                    "vcs": False,
                }
            }
        }
    )

    direct = Link("https://packages.example/company_pkg-1.0-py3-none-any.whl")
    assert not policy.check_link(direct, "company-pkg").allowed

    local_file = tmp_path / "company_pkg-1.0-py3-none-any.whl"
    local_file.write_bytes(b"wheel")
    local = Link(local_file.as_uri())
    assert not policy.check_link(local, "company-pkg").allowed

    vcs = Link("git+https://example.invalid/repo.git@main")
    assert not policy.check_link(vcs, "company-pkg").allowed

    permissive_direct = PackageSourcePolicy.from_dict(
        {"packages": {"company-pkg": {"indexes": [], "direct": True, "local": True}}}
    )
    assert permissive_direct.check_link(direct, "company-pkg").allowed
    assert permissive_direct.check_link(local, "company-pkg").allowed


def test_direct_link_substitution_does_not_reuse_index_authority() -> None:
    internal = "https://internal.example/simple/"
    artifact = "https://cdn.example/company_pkg-1.0-py3-none-any.whl"
    policy = PackageSourcePolicy.from_dict(
        {
            "packages": {
                "company-pkg": {
                    "indexes": [internal],
                    "direct": False,
                    "local": False,
                }
            }
        }
    )
    indexed = Link(
        artifact,
        source=SourceIdentity(
            "index",
            internal + "company-pkg/",
            artifact_url=artifact,
        ),
    )
    direct = Link(artifact)
    assert policy.check_link(indexed, "company-pkg").allowed
    assert not policy.check_link(direct, "company-pkg").allowed


def test_hash_constraint_applies_to_url_hash_and_local_bytes(tmp_path: Path) -> None:
    payload = b"fixed artifact bytes"
    import hashlib

    digest = hashlib.sha256(payload).hexdigest()
    policy = PackageSourcePolicy.from_dict(
        {
            "packages": {
                "company-pkg": {
                    "indexes": ["https://internal.example/simple/"],
                    "hashes": [f"sha256:{digest}"],
                }
            }
        }
    )

    good = Link(
        f"https://cdn.example/company_pkg-1.0-py3-none-any.whl#sha256={digest}",
        source=SourceIdentity("index", "https://internal.example/simple/company-pkg/"),
    )
    bad = Link(
        f"https://cdn.example/company_pkg-1.1-py3-none-any.whl#sha256={'0' * 64}",
        source=SourceIdentity("index", "https://internal.example/simple/company-pkg/"),
    )
    assert policy.check_link(good, "company-pkg").allowed
    decision = policy.check_link(bad, "company-pkg")
    assert not decision.allowed
    assert "hash" in decision.reason

    local = tmp_path / "company_pkg-1.0-py3-none-any.whl"
    local.write_bytes(payload)
    local_link = Link(local.as_uri())
    local_policy = PackageSourcePolicy.from_dict(
        {
            "packages": {
                "company-pkg": {
                    "local": True,
                    "hashes": {hashlib.sha256().name: [digest]},
                }
            }
        }
    )
    assert local_policy.check_link(local_link, "company-pkg").allowed


def test_missing_source_fails_closed_with_locatable_reason() -> None:
    policy = PackageSourcePolicy.from_dict(
        {"packages": {"company-pkg": {"indexes": ["https://internal.example/simple/"]}}}
    )
    decision = policy.check_link(None, "company-pkg")
    assert not decision.allowed
    assert decision.package_name == "company-pkg"
    assert "missing" in decision.reason

    unknown = Link(
        "https://files.pythonhosted.org/company_pkg-9.0-py3-none-any.whl",
        source=SourceIdentity("unknown", ""),
    )
    decision = policy.check_link(unknown, "company-pkg")
    assert not decision.allowed
    assert "could not be established" in decision.reason


def test_policy_loads_from_toml_and_json(tmp_path: Path) -> None:
    toml_path = tmp_path / "policy.toml"
    toml_path.write_text(
        """
[packages.company_pkg]
indexes = ["https://internal.example/simple/"]
direct = false
hashes = ["sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
""",
        encoding="utf-8",
    )
    policy = load_source_policy(toml_path)
    assert policy is not None
    assert policy.enabled
    assert policy.rule_for("Company-Pkg").indexes == (
        "https://internal.example/simple/",
    )

    json_path = tmp_path / "policy.json"
    json_path.write_text(
        json.dumps(
            {
                "default": "deny",
                "packages": {
                    "company-pkg": {
                        "indexes": ["https://internal.example/simple/"],
                        "direct": False,
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    policy = load_source_policy(json_path)
    assert policy is not None
    assert not policy.rule_for("unlisted").allow_direct
    assert (
        policy.check_link(
            Link("https://pypi.org/simple/unlisted/x.whl"), "unlisted"
        ).allowed
        is False
    )


def test_finder_without_policy_preserves_all_sources() -> None:
    internal = "https://internal.example/simple/"
    public = "https://pypi.org/simple/"
    pages = {
        internal + "company-pkg/": _page(
            "https://cdn.internal.example/company_pkg-1.0-py3-none-any.whl"
        ),
        public + "company-pkg/": _page(
            "https://files.pythonhosted.org/company_pkg-99.0-py3-none-any.whl"
        ),
    }
    finder, _ = _finder(
        pages,
        index_urls=[internal, public],
        policy=PackageSourcePolicy.permissive(),
    )
    req = install_req_from_line("company-pkg")
    found = finder.find_requirement(req, upgrade=True)
    assert found is not None
    assert str(found.version) == "99.0"
