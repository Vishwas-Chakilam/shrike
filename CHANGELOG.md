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
- Features are separate packages, each with its own tests, that can be developed and built alone. See [docs/architecture.md](docs/architecture.md).
- `--type` runs one kind of test, and `--stop-after` ends a scan after a phase. `shrike types` and `shrike phases` list them. A scan narrowed this way says so in every report, and exits with code 3 when `--stop-after` or a type with nothing to check leaves a gap.
- Coverage of testing standards in every report, and `shrike standards`.
- `shrike dashboard`: a private, read-only web page with your scans and findings.
- Every scan is compared with the one before it, and `shrike compare` compares any two. Deep scans also test how an API copes with unusual input.
- Two test accounts let Shrike check that one user cannot read another's records.
- `shrike sbom` and the scan type `licenses`: a CycloneDX bill of materials, and a licence policy for dependencies.
- `shrike skills`: reviewable notes that guide a configured language model.
- `shrike assistant`: a Model Context Protocol server, so that a coding assistant can start scans and read results.
- Known flaws in the packages inside your container images (`--type container`).
- `SHRIKE_APP_` variables give the sandboxed application settings that Shrike cannot make up.
- Existing tests also run for Django, Playwright, Go, Rust, Java, .NET and Ruby projects, with line coverage for Python and Node.js.
- Journeys: Shrike creates, reads, changes and deletes records through the application's own API, and checks every step.
- `shrike ci` writes a pull request pipeline, summarises a scan and judges a finished one again.
- If Shrike itself fails during a step, the error is saved in the scan's folder and the report says where.

### Changed

- A finding counts as fixed only if every check that reported it ran again without new gaps. A problem that two scanners report keeps the evidence of both.
- `max_cost_usd` and `--max-cost` are hard limits, also across several workers. **They now need both model prices**: without prices, set 0 for a local model or remove the limit.
- `--offline` now also keeps remote models and telemetry from being used.
- A project's `shrike.yaml` can no longer turn on evidence that you turned off.
- `shrike ci gate --baseline` refuses a scan of another project, and `--require` names checks that must have run.
- Evidence without a checksum no longer verifies a finding. Reports name files that changed during the scan, and the version that ran it.
- The dashboard link works once.
- **The licence is now proprietary.** Version 0.1 was published under the MIT License. See [LICENSE](LICENSE).
- The old form, `shrike --target DIR --output DIR`, still works and still needs no other programs.
