# Package source policy

pip normally considers every configured index and direct URL during dependency
resolution. A package source policy lets an organisation declare, before
resolution starts, which sources are eligible for specific projects. This is
useful when a private package name also exists on a public index: a higher
public version is never selected unless the policy allows that public source.

The policy is keyed by the PEP 503 normalized project name. Use
`--package-source-policy PATH` (or the alias `--source-policy PATH`) with a TOML
or JSON file:

```toml
[indexes]
internal = "https://packages.example/simple/"
public = "https://pypi.org/simple/"

[default]
indexes = ["public"]
direct = false
local = false

[packages.company-pkg]
indexes = ["internal"]
direct = false
local = false
hashes = ["sha256:0123456789abcdef..."]
```

The `[default]` rule applies to names without an explicit entry. When any
policy is configured, the default is to reject all sources unless a default
rule says otherwise. This makes the policy fail closed for transitive
dependencies and extras: a strict top-level rule cannot fall back to every
configured index for a child dependency. Calls that do not configure a policy
retain pip's historical behaviour.

Each rule supports:

- `indexes`: index identities allowed for the project. Entries may be URLs,
  defined index aliases, hosts, or glob patterns.
- `direct`: whether direct URL artifacts are allowed.
- `local`: whether local files, directories, and `--find-links` directories are
  allowed.
- `vcs`: whether VCS URLs are allowed.
- `hashes` / `require_hashes`: the hashes an artifact must match, or a
  requirement that the artifact be hash-pinned.

## How source identity is established

The identity of an index candidate comes from the configured index location
that pip requested, not from package metadata. A package's self-reported
`download_url` (or any similar metadata field) is never trusted as provenance.

If an index response is redirected, the configured index location remains the
identity and the final response URL is retained for diagnostics. File links
listed by that response inherit the same index identity even when the file is
served by a CDN on another host. A link is a direct requirement only when it
was not obtained from a trusted index response.

Wheel names are checked against the normalized requested name, and the wheel's
`METADATA` name must agree with that name. Name variants therefore cannot be
used to borrow another project's policy.

## Caches and rejected candidates

Source checks happen before downloading, reading PEP 658 metadata, invoking a
PEP 517 build backend, or unpacking an sdist. They are applied again on download
and preparation paths so a rejected candidate cannot be reached through an HTTP
cache or a wheel cache.

A wheel cache hit must contain an `origin.json` that names the same source
artifact and carries compatible hash evidence. A cache directory alone is not
proof of provenance.

If a source cannot be established, or a candidate's source is not permitted,
pip reports a resolution failure that identifies the project, candidate URL,
and source. It does not silently broaden the policy and continue installing.
