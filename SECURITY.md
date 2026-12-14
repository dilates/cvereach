# Security Policy

## Supported versions

| version | supported |
|---|---|
| 0.1.x | ✅ |

## Reporting a vulnerability

Open a private security advisory on GitHub, or email the maintainer listed on the profile.
Please include a minimal reproduction (SBOM, advisory, graph) and the observed output.

## Scope

cvereach processes untrusted JSON. In scope: crashes, hangs, path traversal when reading inputs,
and any case where a malformed input produces a *wrong verdict instead of an error*.

Out of scope: incorrect verdicts caused by an incomplete call graph (see Limitations in the
README), and advisories that are themselves wrong.
