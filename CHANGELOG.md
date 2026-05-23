# Changelog

All notable changes to `aegis-mcp-server` are documented here. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.18] — 2026-05-22

### Added
- **Automated version sync.** A new `scripts/sync-server-json.mjs` plus an npm `version` lifecycle hook keeps the MCP registry manifest (`server.json`) in lockstep with `package.json` on every `npm version` bump, eliminating the manual step where the registry version could silently drift from the published npm version. A `--check` mode is available as a pre-publish guard.

### Fixed
- **Registry manifest alignment.** Bumped `server.json` `$schema` from `2025-09-16` to `2025-10-17` (latest registry schema) and synced its `version` and npm package entry, which had drifted to `0.1.12` while npm was at `0.1.17`.
- **Removed an erroneous self-dependency.** `aegis-mcp-server` was listed as a dependency of itself in `package.json`; it was never imported and has been removed, with the lockfile regenerated.
- Resolved all `npm audit` findings via lockfile updates to transitive dependencies of the SDK's (unused) HTTP transport. `@modelcontextprotocol/sdk` itself is unchanged.

### Changed
- LICENSE year correction; README header, icons, lifecycle visuals, and version badges refreshed.

## [0.1.17] — 2026-03-27

### Added
- **Ledger entries on task completion.** `aegis_complete_task` now writes a task entry to `.agentpolicy/state/ledger.json` on every completion — construction or normal — making the ledger useful for single-agent workflows, not just multi-agent coordination.

### Changed
- Improved the README footer tagline and refreshed documentation.

## [0.1.16] — 2026-03-23

### Added
- **Construction role** for initial builds and major restructuring. Grants full repository access using native tools, with the `.agentpolicy/` files serving as the blueprint; the MCP logs construction session start/end to the audit trail without enforcing write restrictions.

### Removed
- The automated publish workflow (publishing is now run manually).

### Fixed
- Restored the README that had been overwritten by `mcp-publisher init`.

## [0.1.15] — 2026-03-17

### Changed
- Version bump; no functional changes.

## [0.1.14] — 2026-03-17

### Added
- CI step to auto-sync the `server.json` version from the git tag during publishing.

## [0.1.13] — 2026-03-17

### Added
- GitHub Action for automated npm + MCP registry publishing.
- First publish of `aegis-mcp` to the MCP registry.

## [0.1.12] — 2026-03-17

### Added
- `mcpName` field for MCP registry validation and updated the `server.json` format.

### Changed
- Updated `.gitignore`, LICENSE, and README; aligned `server.json` version.

## [0.1.11] — 2026-03-17

### Added
- Registry icon, `server.json` manifest, and the `mcp-name` tag for MCP registry listing.

### Changed
- README rewritten for universal mode, runtime role selection, and the override protocol.

## [0.1.10] — 2026-03-16

### Added
- **Universal auto-role mode.** The MCP starts without a pre-assigned role; the agent calls `aegis_policy_summary`, presents the available roles to the user, and locks in the chosen role at runtime via `aegis_select_role`.

## [0.1.9] — 2026-03-15

### Fixed
- Override token TTL extended from 60 seconds to 5 minutes, preventing tokens from expiring during tool-approval dialogs.

## [0.1.8] — 2026-03-15

### Added
- **Override handshake.** Blocked actions can be overridden with single-use, time-limited tokens that require explicit human confirmation; every override is recorded to the audit log with `human_confirmed: true`.

## [0.1.7] — 2026-03-15

### Fixed
- Permission evaluation now lets writable paths take precedence over `read_only` paths, fixing incorrect denials.

## [0.1.6] — 2026-03-15

### Added
- Startup update checker that notifies when a newer published version is available.

## [0.1.5] — 2026-03-15

### Changed
- **Consent-based governance model.** The MCP introduces itself, explains why governance is active, and asks the agent to seek user permission rather than overriding native directives. All denials are logged.

## [0.1.4] — 2026-03-15

### Added
- Enforcement directive surfaced on connection, with automatic logging on all denied actions.

## [0.1.3] — 2026-03-14

### Fixed
- Version string is now read dynamically from `package.json` instead of being hardcoded, keeping the reported version accurate.

## [0.1.2] — 2026-03-14

### Changed
- Version bump; no functional changes.

## [0.1.1] — 2026-03-14

### Fixed
- Defensive property access when reading real-world policy files, hardening the loader against missing or partial fields.

## [0.1.0] — 2026-03-14

### Added
- Initial release. MCP enforcement layer for the Aegis agent governance specification: loads `.agentpolicy/` into process memory and validates every governed agent action (path permissions, content scanning, role boundaries, quality gates) at runtime with zero token overhead, over stdio transport.

[Unreleased]: https://github.com/cleburn/aegis-mcp/compare/v0.1.18...HEAD
[0.1.18]: https://github.com/cleburn/aegis-mcp/compare/v0.1.17...v0.1.18
[0.1.17]: https://github.com/cleburn/aegis-mcp/compare/v0.1.16...v0.1.17
[0.1.16]: https://github.com/cleburn/aegis-mcp/compare/v0.1.15...v0.1.16
[0.1.15]: https://github.com/cleburn/aegis-mcp/compare/v0.1.14...v0.1.15
[0.1.14]: https://github.com/cleburn/aegis-mcp/compare/v0.1.13...v0.1.14
[0.1.13]: https://github.com/cleburn/aegis-mcp/compare/v0.1.12...v0.1.13
[0.1.12]: https://github.com/cleburn/aegis-mcp/compare/v0.1.11...v0.1.12
[0.1.11]: https://github.com/cleburn/aegis-mcp/compare/v0.1.10...v0.1.11
[0.1.10]: https://github.com/cleburn/aegis-mcp/compare/v0.1.9...v0.1.10
[0.1.9]: https://github.com/cleburn/aegis-mcp/compare/v0.1.8...v0.1.9
[0.1.8]: https://github.com/cleburn/aegis-mcp/compare/v0.1.7...v0.1.8
[0.1.7]: https://github.com/cleburn/aegis-mcp/compare/v0.1.6...v0.1.7
[0.1.6]: https://github.com/cleburn/aegis-mcp/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/cleburn/aegis-mcp/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/cleburn/aegis-mcp/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/cleburn/aegis-mcp/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/cleburn/aegis-mcp/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/cleburn/aegis-mcp/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/cleburn/aegis-mcp/releases/tag/v0.1.0
