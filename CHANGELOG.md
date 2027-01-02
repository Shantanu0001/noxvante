# Changelog

## 1.0.2-dev · Unreleased

- Add an optional offline [historical DNS replay](evidence/historical.md) for three CTU logs. Check window counts, rejected names and refusal to publish when too many replies are missing.

- Compare Zeek transactions, Suricata EVE replies and TShark packet fields on the same synthetic DNS capture. Check that the managed Zeek profile withholds output for a query-only capture.

- Add an optional offline Suricata replay and record synthetic DNS rule matches, EVE v3 reply counts and audit results. The standard tests run without Suricata.

- Combine the DNS header and EDNS response fields in both packet adapters. Exclude malformed fields and count extended errors correctly when computing the NXDOMAIN fraction. Detection thresholds are unchanged.

- Add build and effective policy digests, input lines, ignored rows and EVE exclusion counts to completed detection audits. The native report format stays unchanged.
- Separate incompatible audit streams and flag repeated input bytes. Count their coverage once per monitoring period. Add optional scheduled start checks. See [monitor migration](docs/OPERATIONS.md).

- Validate numeric DNS response codes against supported names and require integer query opcodes when present. Reject unknown mnemonics. Interpret RCODE0 and RCODE3 consistently with numeric responses.
- Count conflicting response pairs in completed detection audit events. Rebuild the application and use matching adapters. See [sensor checks](docs/OPERATIONS.md).

- Require retention-compatible IDs in the development service template. Update schedulers before switching templates. Check both sensor profiles with synthetic fixtures.
- Report skipped outbox entries by reason. Use full option names for retention commands. Preview remains the default.
- Require explicit event and attribute distribution and a matching internal audience approval for MISP conversion. Reject sharing groups and unsupported markings.
- Preserve handling metadata in watchlists and refuse Suricata rule export for MISP rows, including older conversions. See the [migration instructions](docs/CONTROLS.md).
- Add the optional closed-window runner, dependency inventory checks and weekly GitHub Actions update checks to the source checkout.

## 1.0.1 · 30 December 2026

- Preserve decimal Zeek timestamps through window assignment and reject purely numeric response names.
- Validate STIX and MISP source UUIDs and normalize their case before duplicate checks.
- Keep baseline thresholds and source digests with the model's holdout results.
- Reject mixed managed audit streams and impossible completion counts.

Use an integer `rcode` for numeric DNS responses. Supply non-nil, hyphenated UUIDs for imported source IDs. Keep each sensor and managed configuration in its own audit stream. Model scoring and default review thresholds are unchanged.

Use the [1.0.1 release record](https://github.com/Shantanu0001/noxvante/blob/v1.0.1/docs/RELEASE.md) for measured results, test boundaries and operational limits.

## 1.0.0 · 30 December 2026

First NOXVANTE release for Linux. The release targets defensive DNS investigation and controlled evaluation.

- Review failed lookups across distinct sites for each client and time window.
- Read Zeek DNS JSON, Suricata EVE v3 replies and authorized packet captures.
- Normalize hostnames using IDNA and a bundled Public Suffix List snapshot.
- Check time-bounded watchlists, replay labeled observations and evaluate an optional local model.
- Export privacy-aware summaries and verify builds against the bundled application inventory.
