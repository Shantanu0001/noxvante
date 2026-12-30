# Changelog

## Unreleased

- Preserve decimal Zeek timestamps through window assignment and reject purely numeric response names.
- Validate STIX and MISP source UUIDs and normalize their case before duplicate checks.
- Keep baseline thresholds and source digests with the model's holdout results.
- Reject mixed managed audit streams and impossible completion counts.

## 1.0.0 · 30 December 2026

First NOXVANTE release for Linux. The release targets defensive DNS investigation and controlled evaluation.

- Review failed lookups across distinct sites for each client and time window.
- Read Zeek DNS JSON, Suricata EVE v3 replies and authorized packet captures.
- Normalize hostnames using IDNA and a bundled Public Suffix List snapshot.
- Check time-bounded watchlists, replay labeled observations and evaluate an optional local model.
- Export privacy-aware summaries and verify builds against the bundled application inventory.

Use the [release record](docs/RELEASE.md) for measured results, test boundaries and operational limits.
