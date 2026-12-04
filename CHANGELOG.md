# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-04

### Added

- `plainaudit.py`: offline directory review-aid generator — inventories files
  with hashes, quotes risky-pattern lines (process execution, network calls,
  secret-looking strings) and writes a `CHECKED` checklist the reviewer fills
  in. The output is a review aid, not a security verdict.
- Test suite (22 tests, stdlib `unittest`).
- CI workflow (GitHub Actions, Python 3.10–3.12 matrix; package supports 3.9+).
- README with an explicit "what this is not" section.

[0.1.0]: https://github.com/draftbyte/plainaudit/releases/tag/v0.1.0
