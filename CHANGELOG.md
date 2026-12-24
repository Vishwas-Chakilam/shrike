# Changelog

## 0.2.0 (not released yet)

### Added

- `shrike scan` runs a full assessment: project discovery, static checks, planning, a sandboxed copy of the application, dynamic tests, verification and reports. The mode is `quick`, `standard` or `deep`.
- A gateway checks every tool run against a policy. Risky actions, such as building an image, need your approval.
- Scans survive a crash or a closed terminal. `shrike resume` continues without repeating finished steps.
- `shrike cancel` stops a scan, and `shrike cancel --all` stops everything.
- Reports in PDF, HTML, JSON, SARIF and CSV.
- An optional language model, for planning and for reviewing findings. Scans also work without one.
- Optional MCP servers, OpenBao or Vault secret references, and OpenTelemetry traces.
- `shrike delete` removes the stored data of ended scans.

### Changed

- **The licence is now proprietary.** Version 0.1 was published under the MIT License. See [LICENSE](LICENSE).
- The old form, `shrike --target DIR --output DIR`, still works and still needs no other programs.
