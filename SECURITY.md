# Security and data handling

This candidate is for authorized evaluation. Keep manual review between a finding and any action. No public support or vulnerability-response SLA is established.

## Supported scope

The current 4.1.0rc2 candidate is the review target. There are no supported stable releases or backport commitments. Reproduce on a disposable, unprivileged Linux account using synthetic data if possible.

## Reporting

Before public release the maintainer should enable a private reporting channel and verify delivery. If the hosting repository offers private vulnerability reporting, use it. Otherwise contact the maintainer privately through an independently verified channel. Do not post live logs, captures, addresses, hostnames, credentials, key material, customer details or sensitive reproduction data in public issues. Include the version, affected command, impact, environment class and a minimal sanitized case.

## Packet decoder advisory · 29 December 2026

The optional capture adapters invoke system TShark. [Wireshark advisory 2026-157](https://www.wireshark.org/security/wnpa-sec-2026-157) identifies affected releases through 4.6.10 in the 4.6 series, as well as 5.0.0. The upstream fixes for this advisory start at 4.6.11 and 5.0.1 on their respective branches. Check [current advisories](https://www.wireshark.org/security/) and distribution backports before use. A successful capture or package integrity check cannot establish patch status.

If patches are pending, defer untrusted PCAP processing and wide live collection. Use the log-based workflow with approved data. The core CLI and automated source tests can run without Wireshark. Keep TShark, Dumpcap and related shared libraries on a consistent vendor-supported package set. Do not mix distribution repositories to obtain a newer decoder. Rerun adapter self-tests and a narrow, authorized trial after patching.

## Boundaries

| Risk | Existing measure | Residual work |
| --- | --- | --- |
| Malformed or excessive input | Batch line limit, optional strict mode, managed limits, live queue caps, explicit schema | Run in a low-privilege account with independent CPU, memory and storage quotas. Unselected packets still cost processing time |
| Sensitive names, IPs or correlations | Redacted detection output, aggregate adapter summaries and optional report protection | Secure source, temporary volumes, process environment, terminal history, swap and backups. Avoid raw mode unless approved |
| Local file substitution | Batch snapshots, create-only file publication, pinned zipapp in adapters, selected digest pins | Require trusted parent directories, protect binaries and inputs. A local attacker controlling the worker account is outside these guarantees |
| Unreliable sensor data | Rejections, coverage counts, live loss reporting, partial flags and degraded status | Check resolver direction, NAT, packet duplication and missing observations independently. Authentication of DNS payloads is outside this tool |
| Indicator misuse | Narrow converter, validity checks and explicit identifiers | Verify provenance, sharing scope and expiry independently. Remove rules before expiration |
| Supply chain | Readable source, deterministic zipapp, notices, component hashes and release checks | Verify upstream identity, patch all tools, scan dependencies and authenticate the release under a maintainer-controlled identity |

Never grant elevated privileges to the Python scripts or TShark. Use the distribution's approved capture setup for Dumpcap. Capture access is sensitive even in a virtual machine. The systemd template is for offline jobs only. Never enable it as an interactive capture service.

The monitor suppresses child diagnostic text to limit accidental leakage. A generic failure may require separate local troubleshooting with synthetic inputs. A forced termination may leave scratch files, a temporary history file or a running child until it stops. Verify process termination, isolate remnants and follow the approved retention procedure. A crash can lose unsaved windows.

The release manifest checks file bytes. It cannot establish publisher identity. Never use files from a writable shared checkout as a privileged service source. See [release checks](docs/RELEASE.md).
