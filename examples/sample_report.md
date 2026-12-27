# DevOps Audit Report

**Repository:** https://github.com/httpie/cli

| Critical | High | Medium | Low | Total |
|---:|---:|---:|---:|---:|
| 0 | 0 | 1 | 0 | 1 |

## Summary

| Severity | Rule | Location | Issue |
|---|---|---|---|
| medium | CI-004 | `.github/workflows/release-pypi.yml:28` | Third-party GitHub Action pinned to a mutable branch reference (master) instead of a specific version tag or commit SHA. |

## Findings

### 1. [MEDIUM] CI-004: Third-party action pinned to a mutable branch

- **Location:** .github/workflows/release-pypi.yml, line 28
- **Category:** ci
- **Issue:** Third-party GitHub Action pinned to a mutable branch reference (master) instead of a specific version tag or commit SHA.
- **Evidence:** uses: pypa/gh-action-pypi-publish@master at line 28 in .github/workflows/release-pypi.yml
- **Recommendation:** Pin the action to a specific version tag (e.g., @v1.8.1) or full commit SHA.
