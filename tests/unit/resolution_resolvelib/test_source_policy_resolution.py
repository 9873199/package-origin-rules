from __future__ import annotations

from pathlib import Path

import pytest

from pip._vendor.packaging.utils import canonicalize_name, parse_wheel_filename
from pip._vendor.packaging.version import Version

from pip._internal.cache import WheelCache
from pip._internal.exceptions import PackageSourcePolicyError
from pip._internal.index.collector import LinkCollector
from pip._internal.index.package_finder import PackageFinder
from pip._internal.models.direct_url import ArchiveInfo, DirectUrl
from pip._internal.models.link import Link
from pip._internal.models.search_scope import SearchScope
from pip._internal.models.selection_prefs import SelectionPreferences
from pip._internal.models.source_policy import PackageSourcePolicy, SourceIdentity
from pip._internal.req.constructors import (
    install_req_from_line,
    install_req_from_req_string,
)
from pip._internal.resolution.resolvelib.factory import Factory
from pip._internal.resolution.resolvelib.resolver import Resolver

from tests.lib.wheel import make_wheel


class _FakeResponse:
    def __init__(self, url: str, text: str) -> None:
        self.url = url
        self.content = text.encode()
        self.headers = {"Content-Type": "text/html; charset=utf-8"}
        self.status_code = 200
        self.reason = "OK"
        self.from_cache = False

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

    def is_secure_origin(self, link: Link) -> bool:
        return True

    def head(self, url: str, allow_redirects: bool = True, **kwargs: object):
        return self.get(url)

    def get(self, url: str, headers: object = None, **kwargs: object):
        return _FakeResponse(url, self.pages[url])


def _page(*links: str) -> str:
    anchors = "".join(f'<a href="{link}">link</a>' for link in links)
    return f"<html><body>{anchors}</body></html>"


def _index_pages() -> tuple[dict[str, str], str, str]:
    internal = "https://internal.example/simple/"
    public = "https://pypi.org/simple/"
    pages = {
        internal + "parent/": _page(
            "https://internal.example/artifacts/parent-1.0-py2.py3-none-any.whl"
        ),
        internal + "child/": _page(
            "https://internal.example/artifacts/child-1.5-py2.py3-none-any.whl",
            "https://internal.example/artifacts/child-2.0-py2.py3-none-any.whl",
        ),
        internal + "grandchild/": _page(
            "https://internal.example/artifacts/grandchild-1.0-py2.py3-none-any.whl"
        ),
        public + "parent/": _page(
            "https://files.pythonhosted.org/parent-9.0-py2.py3-none-any.whl"
        ),
        public + "child/": _page(
            "https://files.pythonhosted.org/child-9.0-py2.py3-none-any.whl"
        ),
        public + "grandchild/": _page(
            "https://files.pythonhosted.org/grandchild-9.0-py2.py3-none-any.whl"
        ),
        internal + "missing-pkg/": _page(),
        public + "missing-pkg/": _page(),
    }
    return pages, internal, public


def _finder(
    pages: dict[str, str], index_urls: list[str], policy: PackageSourcePolicy
) -> PackageFinder:
    return PackageFinder.create(
        link_collector=LinkCollector(
            _FakeIndexSession(pages),
            SearchScope([], index_urls, False),
        ),
        selection_prefs=SelectionPreferences(allow_yanked=True),
        source_policy=policy,
    )


class _FakePreparer:
    def __init__(self, distributions: dict[tuple[str, str], object]) -> None:
        self.distributions = distributions
        self.prepared: list[Link] = []

    def prepare_linked_requirement(
        self, req: object, parallel_builds: bool = False
    ) -> object:
        link = req.link
        self.prepared.append(link)
        name, version, _, _ = parse_wheel_filename(link.filename)
        key = (canonicalize_name(name), str(version))
        return self.distributions[key]


def _distribution(
    name: str,
    version: str,
    *,
    requirements: list[str] | None = None,
    extras: list[str] | None = None,
):
    updates: dict[str, object] = {}
    if requirements:
        updates["Requires-Dist"] = requirements
    if extras:
        updates["Provides-Extra"] = extras
    return make_wheel(name, version, metadata_updates=updates).as_distribution(name)


def _internal_policy(internal: str) -> PackageSourcePolicy:
    return PackageSourcePolicy.from_dict(
        {
            "packages": {
                "parent": {"indexes": [internal]},
                "child": {"indexes": [internal]},
                "grandchild": {"indexes": [internal]},
            }
        }
    )


def test_transitive_extras_and_backtracking_stay_within_policy() -> None:
    pages, internal, public = _index_pages()
    finder = _finder(pages, [internal, public], _internal_policy(internal))
    distributions = {
        ("parent", "1.0"): _distribution(
            "parent",
            "1.0",
            requirements=[
                "child>=1",
                'grandchild==1.0; extra == "feature"',
            ],
            extras=["feature"],
        ),
        ("child", "1.5"): _distribution("child", "1.5"),
        # This candidate is allowed but unusable; the resolver must backtrack
        # from it rather than fall through to the public index.
        ("child", "2.0"): _distribution(
            "child", "2.0", requirements=["missing-pkg>=1"]
        ),
        ("grandchild", "1.0"): _distribution("grandchild", "1.0"),
    }
    preparer = _FakePreparer(distributions)
    resolver = Resolver(
        preparer=preparer,  # type: ignore[arg-type]
        finder=finder,
        wheel_cache=None,
        make_install_req=install_req_from_req_string,
        use_user_site=False,
        ignore_dependencies=False,
        only_dependencies=False,
        ignore_installed=True,
        ignore_requires_python=False,
        force_reinstall=False,
        upgrade_strategy="to-satisfy-only",
    )

    result = resolver.resolve([install_req_from_line("parent[feature]")], False)
    assert result is not None
    assert resolver._result is not None
    chosen = {
        candidate.project_name: candidate
        for identifier, candidate in resolver._result.mapping.items()
        if "[" not in identifier
    }

    assert {name: candidate.version for name, candidate in chosen.items()} == {
        "parent": Version("1.0"),
        "child": Version("1.5"),
        "grandchild": Version("1.0"),
    }
    # The allowed-but-conflicting 2.0 candidate was tried and backtracked.
    assert any(
        link.url.endswith("/child-2.0-py2.py3-none-any.whl")
        for link in preparer.prepared
    )
    assert any(
        link.url.endswith("/child-1.5-py2.py3-none-any.whl")
        for link in preparer.prepared
    )

    # Every selected candidate and every dependency edge points at the
    # internal index, despite public versions being higher.
    for candidate in chosen.values():
        assert candidate.source_link is not None
        source = candidate.source_link.source
        assert source is not None
        assert source.identity.startswith("https://internal.example/simple/")
        assert "pypi.org" not in candidate.source_link.url

    assert finder.source_policy_skipped_reasons()


class _ExplodingPreparer:
    def __init__(self) -> None:
        self.calls = 0

    def prepare_linked_requirement(self, req: object, parallel_builds: bool = False):
        self.calls += 1
        raise AssertionError("a rejected candidate must not be prepared")


def test_rejected_sdist_is_blocked_before_build_metadata(tmp_path: Path) -> None:
    internal = "https://internal.example/simple/"
    policy = PackageSourcePolicy.from_dict(
        {"packages": {"company-pkg": {"indexes": [internal], "direct": False}}}
    )
    finder = _finder({}, [], policy)
    preparer = _ExplodingPreparer()
    factory = Factory(
        finder=finder,
        preparer=preparer,  # type: ignore[arg-type]
        make_install_req=install_req_from_req_string,
        wheel_cache=WheelCache(str(tmp_path / "cache")),
        use_user_site=False,
        force_reinstall=False,
        ignore_installed=True,
        ignore_requires_python=False,
        py_version_info=None,
    )
    # A direct sdist from an untrusted host.  The policy must reject it before
    # any PEP 517 metadata hook could execute setup.py/build-backend code.
    link = Link("https://public.example/company_pkg-1.0.tar.gz")
    with pytest.raises(PackageSourcePolicyError, match="direct URL"):
        factory._make_base_candidate_from_link(
            link,
            install_req_from_line(
                "company-pkg @ https://public.example/company_pkg-1.0.tar.gz"
            ),
            canonicalize_name("company-pkg"),
            Version("1.0"),
        )
    assert preparer.calls == 0


def test_wheel_cache_must_record_matching_source_evidence(tmp_path: Path) -> None:
    internal = "https://internal.example/simple/"
    page = internal + "company-pkg/"
    policy = PackageSourcePolicy.from_dict(
        {"packages": {"company-pkg": {"indexes": [internal]}}}
    )
    finder = _finder({}, [], policy)
    cache = WheelCache(str(tmp_path / "cache"))
    preparer = _FakePreparer(
        {
            ("company-pkg", "1.0"): _distribution("company_pkg", "1.0"),
        }
    )
    factory = Factory(
        finder=finder,
        preparer=preparer,  # type: ignore[arg-type]
        make_install_req=install_req_from_req_string,
        wheel_cache=cache,
        use_user_site=False,
        force_reinstall=False,
        ignore_installed=True,
        ignore_requires_python=False,
        py_version_info=None,
    )
    source = Link(
        "https://internal.example/artifacts/company_pkg-1.0.tar.gz",
        source=SourceIdentity("index", page),
    )
    cache_dir = Path(cache.get_path_for_link(source))
    cache_dir.mkdir(parents=True)
    make_wheel("company_pkg", "1.0").save_to_dir(cache_dir)

    # A cache hit with no origin.json is not evidence of the same source.
    with pytest.raises(PackageSourcePolicyError, match="origin.json"):
        factory._make_base_candidate_from_link(
            source,
            install_req_from_line("company-pkg==1.0"),
            canonicalize_name("company-pkg"),
            Version("1.0"),
        )

    cache.record_download_origin(
        str(cache_dir),
        DirectUrl(
            url=source.url,
            archive_info=ArchiveInfo(hashes={"sha256": "a" * 64}),
        ),
    )
    candidate = factory._make_base_candidate_from_link(
        source,
        install_req_from_line("company-pkg==1.0"),
        canonicalize_name("company-pkg"),
        Version("1.0"),
    )
    assert candidate is not None
    requirement = candidate.get_install_requirement()
    assert requirement is not None
    assert requirement.source_link == source
    assert requirement.link is not None
    assert requirement.link.is_file
    assert requirement.link.url != source.url
