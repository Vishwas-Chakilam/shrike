# Roadmap

Shrike is a working beta for supervised use: a developer runs it, reads the report and decides. Before it can be sold as an unattended release gate, the open points below need work. They come from an outside review of 25 December 2026, whose numbers are in brackets.

## Done after the review

- Findings are not lost when two scanners report the same problem and one of them runs again (02).
- "Fixed" needs every check that reported the finding to run again without new gaps (01). Tests that only partly pass now are named (07).
- A baseline must be of the same project and application (03). `shrike ci gate --require` demands results of named checks (08).
- The dollar limit needs known prices, and holds across several workers and after a crash (04).
- Only evidence with a matching checksum verifies a finding (05).
- If one report format fails, the others say that the scan is incomplete, and no older file stays behind (06).
- `--offline` covers models and telemetry (10).
- Reports name files that changed during a scan (14).
- Cleanup reports an error if it cannot see whether containers are left (15).
- A project cannot turn on evidence that you withheld (25). The dashboard link works once (26, partly).
- API descriptions are read with a size limit after expansion (27).
- Reports keep the version that ran the scan (28), and unreadable records make a report incomplete (29).
- Stopping a tool on Windows takes seconds and ends everything it started (30).
- The integration tests, CodeQL and a clean installation of the packages have workflows (16, partly). The runner table is up to date (18).

## Next: trust and privacy

- **Reports to pass on** (09): leave out screenshots and raw files that nobody has reviewed. Today, `report.include_evidence: false` leaves out all evidence.
- **Paused scans and upgrades** (13): finish or cancel paused scans before you install a new version. A saved scan does not yet keep the timing and order of its steps.
- **One version of the source** (14): scan a fixed copy instead of only noticing changes.
- **Requirements** (20): show for each acceptance criterion what was tested. Today a requirement passes when all its linked tests pass.
- **Dashboard sign-in** (26): a session that other web servers on the same computer cannot see.

## Next: operation

- **Confined scanners** (11): host scanners run with your rights. Run them in containers with their own limits, including disk space.
- **Shared computers** (12): separate accounts and an audit log that is stored elsewhere. Until then, use one Shrike per person.
- **Storage** (21): versioned migrations, automatic retention, and a tested backup and restore.
- **Questions during a scan** (22): ask for missing settings and unclear requirements, not only for approvals.
- **Releases** (16, 23): run the integration tests on the exact packages of a release, sign them, and check a new runner's tools first.
- **The old command** (19): `shrike --target` writes into the current folder unless you name another one.
- **Standards** (24): name the edition and what was left out in exported summaries.

## Next: more tests

- Whether data survives a restart of the application.
- Command-line programs in Go, Rust, Java and .NET. Cypress, PHPUnit and Android tests.
- Native desktop frameworks other than Python and Electron. macOS.
- A test with several real model providers.

## Decisions for the owner

- Whether to publish the packages on an index such as PyPI, and under which names (17). The licence is MIT.
- An address for security reports, an outside security test, and a certificate to sign releases.
