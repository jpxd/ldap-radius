# Changelog

## [2.0.0] - unreleased

Complete rewrite. **Breaking:** new config format and new defaults. See [Migrating from v1](README.md#migrating-from-v1).

### Added
- YAML config (`config.example.yaml`) with `LDAP_RADIUS_*` env overrides and `*_FILE` secrets
- Per-client shared secrets matched by source IP/CIDR
- `Message-Authenticator` validation and signing (BlastRADIUS / CVE-2024-3596), required by default
- `Status-Server` (RFC 5997)
- LDAP: `ldaps://`, StartTLS with certificate verification, custom CA, timeouts, anonymous search
- Group checks (`required_groups`) and per-group reply attributes (VLAN, `Filter-Id`, `Class`)
- `/healthz`, `/readyz`, Prometheus `/metrics`, `healthcheck` subcommand
- Structured logging (`log/slog`, text/JSON)
- Multi-arch distroless image `ghcr.io/jpxd/ldap-radius`, release binaries via GoReleaser
- docker-compose demo stack and end-to-end integration tests

### Changed
- Config moved from `config.gcfg` (INI) to YAML. `[ldap] host` + `secure` became `ldap.url` + `ldap.start_tls`.
- Switched RADIUS library to `layeh.com/radius` and LDAP library to `github.com/go-ldap/ldap/v3`
- Rejects no longer include a `Reply-Message`

### Removed
- Accounting responses (only port 1812 / authentication is served)

### Fixed
- LDAP filter injection: usernames are now escaped
- LDAP errors no longer crash the process
- StartTLS no longer skips certificate verification silently

## 1.x

Original untagged version: RADIUS PAP against LDAP, configured with `config.gcfg`.
