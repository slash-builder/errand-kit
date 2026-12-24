# Changelog

All notable changes to this crate are documented here. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the crate follows [Semantic Versioning](https://semver.org/) (pre-1.0: a breaking change bumps the minor version).

## [Unreleased]

## [0.1.1](https://github.com/slash-builder/errand-kit/compare/v0.1.0...v0.1.1) - 2026-12-24

### Added

- *(kit-service)* add benixos-agent Kit service entry point and kit.toml (0.2 row 10) ([#23](https://github.com/slash-builder/errand-kit/pull/23))

### Fixed

- build clean on current stable ([#9](https://github.com/slash-builder/errand-kit/pull/9))

### Other

- *(deps)* Bump jsonschema from 0.30.0 to 0.61.2 ([#3](https://github.com/slash-builder/errand-kit/pull/3))
- *(deps)* Bump sha2 from 0.10.9 to 0.11.3 ([#4](https://github.com/slash-builder/errand-kit/pull/4))
- *(deps)* Bump globset from 0.4.20 to 0.4.22 ([#6](https://github.com/slash-builder/errand-kit/pull/6))
- *(deps)* Bump clap from 4.6.7 to 4.6.9 ([#12](https://github.com/slash-builder/errand-kit/pull/12))
- *(deps)* bump pin-project-lite off the yanked 0.2.17 ([#16](https://github.com/slash-builder/errand-kit/pull/16))

### Changed
- Inspect-only gate commands resolve program names through a fixed `PATH` (`/usr/bin:/bin`); only recipes that opt in to `gate_commands_execute_tree` use the Kit's own `PATH`.
- The patch builder now enforces its git output cap while git writes, not only when the output is read.

## [0.1.0] - 2026-10-27

### Added
- The contract: `spec/ERRAND.md`, six JSON Schemas generated from the Rust types, and shared conformance fixtures.
- The engine: prepare, boundary, worker, gates and record phases; the verdict computed in code wins.
- A container boundary verifier (nine required checks, three reported-only), a bubblewrap backend, and a test-only no-sandbox backend.
- A Claude CLI worker with a cleared environment and a hard tool allowlist checked against what the CLI reports, and a scripted fake worker.
- An idempotent outbox with read-back delivery, a fail-closed usage governor, and file and in-memory trackers.
- A patch validator (symlinks, modes, binary, path tricks, protected and out-of-scope paths, size) and a patch builder that never runs
  git inside the worker's directory.
- The `errand` command-line tool.
- Recipe gate commands are limited to inspect-only programs unless the recipe sets `gate_commands_execute_tree`.
