# NOXVANTE

**DNS review for security analysts and detection engineers**
4.1.0rc2 · 29 December 2026 · Linux · Research release candidate

NOXVANTE identifies client time windows worth investigating for possible domain generation algorithm (DGA) activity. It can also check exact hostnames against a reviewed local watchlist. It reports the evidence behind a review and lets a researcher measure a policy against separate incident labels.

**What a review means.** A client may have tried many unrelated names that did not exist, or it may have queried a watched name. A broken application, a resolver problem or a shared DNS forwarder can produce similar observations. Confirm the cause with endpoint and network evidence before escalating. A quiet interval gives no assurance that the host is clean.

[Supply-chain review](docs/SUPPLY_CHAIN.md) · [Methods](docs/METHODS.md) · [Operations](docs/OPERATIONS.md) · [Privacy and ML](docs/CONTROLS.md) · [Changes and comparisons](docs/COMPARISON.md) · [Release checks](docs/RELEASE.md) · [Security](SECURITY.md)

## Why examine DNS this way?

Software that derives changing destinations can outpace a static list of known names. A client may query many nonexistent domains while searching for a reachable one. This behavior is one possible signal for [MITRE ATT&CK T1568.002](https://attack.mitre.org/techniques/T1568/002/). NOXVANTE asks whether failures span several different sites and whether failures make up a substantial share of that client's replies. Both conditions matter. Repeated retries for one typo alone cannot satisfy the site threshold.

The design supports a small Linux lab or an offline review job where raw names should stay near the sensor. It makes the decision reproducible from a fixed input, policy, suffix list and indicator snapshot. It does not generate candidate domains, identify malware families, initiate lookups, upload findings or block traffic. The live adapter listens only when explicitly started.

| User | Useful workflow | Evidence still required |
| --- | --- | --- |
| SOC analyst | Review the reason, counts and time range, then pivot in the authorized source | Client attribution, process tree and outbound activity |
| Detection engineer | Replay fixed policies, test boundaries and inspect rejection and fallback counts | Baseline traffic, review capacity and independent case labels |
| Threat intelligence analyst | Convert a restricted STIX or MISP subset into a time-bounded exact-name list | Rights to share, ownership, validity and withdrawal process |
| Researcher | Compare rule decisions and an optional model on a later cohort | Representative data, leakage controls and uncertainty estimates |

## Upgrading from earlier candidates

The new executable is `dist/noxvante.pyz`. Run the matched adapters from this directory. Keep previous installations intact during validation. The live history, service user, paths, metrics prefix, report naming convention, SIEM fields and STIX/MISP extension keys now use `noxvante`. Update integration mappings explicitly, including `x_noxvante_sid` and `x_noxvante_rev`. Use the new policies and retest suffix grouping before migration. No prior results or models are copied automatically.

## Requirements

| Path | Requirements |
| --- | --- |
| Packaged analysis | Linux, Python 3.11+ with SQLite, protected temporary storage and a trusted copy of this directory. The zipapp includes idna 3.22 and a pinned Public Suffix List snapshot. Verification uses OpenSSL 3 with Ed25519 support. No pip installation for the core |
| Managed file output | Private local filesystem supporting hard links and directory fsync. Size scratch for inputs, database, journals, sorting and output |
| Saved captures | Current patched /usr/bin/tshark and an authorized, closed, ordinary PCAP or PCAPNG file |
| Live pilot | /usr/bin/dumpcap with existing user capture permission, /usr/bin/tshark, /dev/shm, a private home, stable clock and an authorized interface scope |
| Optional features | OpenSSL with CMS support for encrypted reports. Full verification uses OpenSSL, libpsl with Unicode support, a shell and local executable temporary files |

Use an ordinary account. A Linux guest in VMware can analyze its own visible traffic. It has no guaranteed view of the Windows host, other guests or the upstream network. The sensor location determines coverage. For operational study, start with immutable, time-aligned closed logs from an existing sensor. They allow controlled replay after a failure.

## Start from source

In a trusted, clean Linux checkout, build the executable locally and run the checks. Both the source ZIP and a Git clone omit the executable and signature files. The source verification result reports `signature_verified: false`. It checks the inventory and local rebuild without making a publisher identity claim.

```sh
sh ci/verify.sh --source
python3 -I -S dist/noxvante.pyz --version
python3 -I -S dist/noxvante.pyz detect examples/dns.jsonl --summary-only
```

The default example accepts 26 records in eight client windows with zero reviews. See [changes](CHANGELOG.md), [contributing](CONTRIBUTING.md) and [first GitHub publication](docs/GITHUB.md). Capture tools are optional for this workflow. The automated adapter tests use stand-ins.

## Start from the signed lab bundle

Verify the ZIP against the expected SHA-256 received through a trusted channel before extraction. The manifest uses a one-time Ed25519 key. A key bundled with a download cannot identify the publisher on its own. See [verification and trust boundaries](docs/SUPPLY_CHAIN.md). Extract into a fresh private directory. Run the following from the package root.

```sh
(
set -eu
umask 077
/usr/bin/openssl pkeyutl -verify -pubin -inkey release.pub -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
sha256sum -c --quiet SHA256SUMS
python3 -I -S ci/preflight.py
python3 -I -S dist/noxvante.pyz --version
python3 -I -S dist/noxvante.pyz detect examples/dns.jsonl --summary-only
results=$(mktemp -d "$HOME/noxvante-results.XXXXXXXX")
python3 -I -S dist/noxvante.pyz detect examples/dns.jsonl --config examples/replay.toml --watch examples/watch.tsv --output "$results/demo.jsonl"
tail -n 1 "$results/demo.jsonl"
)
```

Both runs accept 26 synthetic events and form eight client windows. The default policy produces zero reviews. The replay policy lowers the site threshold to three and enables an example watchlist. It produces three reviews. Reusing the same output path exits with code 6. The example keeps its results in a private directory under your home directory so the verified package stays unchanged. Never deploy the sample rules or treat test names as malicious.

## Architecture

The command-line application runs locally. Its batch engine also serves both packet adapters. The live adapter buffers events and invokes the engine at window close. Continuous capture therefore has a reporting delay.

```mermaid
flowchart TD
    Z["Zeek JSON or EVE v3"] --> B["Batch CLI"]
    C["Closed capture"] --> T["TShark"]
    L["Authorized UDP replies"] --> D["Dumpcap"]
    D --> T
    T --> A["Offline or live adapter"]
    A --> B
    H["Hostname list"] --> N["Hostname analysis"]
    B --> V["Validate and normalize"]
    N --> V
    S["IDNA and suffix snapshot"] --> V
    V --> Q["Temporary SQLite"]
    Q --> F["Site statistics"]
    Q --> W["Client and time windows"]
    I["Optional timed indicator list"] --> W
    W --> R["Behavior and exact matches"]
    W --> M["Optional shadow model"]
    R --> O["Disclosure and reports"]
    M --> O
    F --> O
```

| Component | Responsibility |
| --- | --- |
| dga.py, ops.py | CLI, file snapshots, policy validation, batch limits, audit and create-only report publication |
| domains.py | Canonical hostnames, IDNA, suffix matching, registrable site boundaries and lexical statistics |
| telemetry.py | Sensor adapters, per-host counters, window aggregation, review reasons, confusion counts and Wilson intervals |
| intel.py and the rules command | Restricted offline indicator conversion and Suricata query-rule text |
| research.py, learning.py | Client-level resampling and optional supervised logistic regression |
| privacy.py | Redaction, pseudonyms, output layouts and optional CMS encryption |
| noxvante_pcap.py, noxvante_live.py | Decode eligible replies with TShark and pass EVE-shaped rows to the pinned executable |
| deploy/ | Example policies, a one-shot systemd template, aggregate audit metrics and an optional retention utility |

## Data flow and trust boundaries

```mermaid
flowchart TD
    subgraph Input["Source boundary"]
        E1["Sensor or local capture"]
        E2["Approved intelligence"]
        E3["Independent incident labels"]
    end
    subgraph Local["Restricted Linux worker"]
        P1["1 Select and validate"]
        P2["2 Canonicalize and group"]
        D1[("Temporary database")]
        P3["3 Decide and evaluate"]
        P4["4 Apply disclosure policy"]
        D2[("Private output files")]
    end
    subgraph Review["Review boundary"]
        E4["Authorized analyst"]
        E5["Optional external collector"]
    end
    E1 -->|"Time, IP, name, reply code"| P1
    P1 --> P2
    P2 --> D1
    E2 -->|"Approved name and validity"| D1
    D1 --> P3
    E3 -->|"Client, start and label"| P3
    P3 -->|"Reasons, counts, optional score"| P4
    P4 -->|"Batch report"| D2
    P4 -->|"Adapter aggregates"| E4
    D2 --> E4
    D2 -.->|"Separate operator-managed transport"| E5
```

1. **Select.** Zeek supplies transaction time, originator, query and optional response. EVE v3 supplies a single-question DNS reply and destination client. The adapters select visible standard-query, non-truncated, single-question replies from source port 53. Frames outside the display filter do not count as selected or skipped.
2. **Normalize.** Validate addresses and hostnames, handle case and the root dot, apply IDNA mapping where appropriate and find one label above the longest matching public or private suffix. For example, two hosts under example.co.uk count as one site. Unknown suffixes contribute to reply fractions but do not increase the explicit failed-site count.
3. **Aggregate.** Group by client IP and a fixed Unix-time interval including its start and excluding its end. The default is 300 seconds with zero offset. Multiple queries are counted separately in the fraction. Distinct sites count once. Do not mix duplicate sensor feeds. The engine keeps no cross-batch state.
4. **Review.** Count NXDOMAIN replies, which report that a name does not exist. Divide by all accepted replies including other errors. Exclude missing responses. With zero replies the ratio is undefined. The default burst rule requires **at least ten distinct eligible NXDOMAIN sites and at least 50% NXDOMAIN replies**. An enabled exact-name match independently triggers review when the indicator covers the whole window. Both reasons can occur together.
5. **Report.** Native batch detection emits reviewed windows and a final summary. Use `--all` to include unflagged windows or `--summary-only` for aggregate output. Packet adapters emit aggregates only. A successful process exit establishes completion. It says nothing about actual incident labels.

**Boundary example** — For one client in a single window, ten distinct eligible failed sites and ten successful replies produce one review. Add one successful reply and the fraction falls to 10/21. Nine failed sites with no successes also produce no burst. An independently active watchlist match could still trigger a batch review.

## Other workflows

```sh
python3 -I -S dist/noxvante.pyz analyze examples/hosts.txt
python3 -I -S dist/noxvante.pyz detect examples/eve.jsonl --sensor eve3 --all
results=$(mktemp -d "$HOME/noxvante-exports.XXXXXXXX") || exit 1
python3 -I -S dist/noxvante.pyz convert examples/stix.json --source stix --owner lab --output "$results/reviewed.tsv"
python3 -I -S dist/noxvante.pyz rules examples/watch.tsv --output "$results/lab.rules"
python3 -I -S dist/noxvante.pyz detect --help
```

Hostname analysis is descriptive. It computes length, entropy, character and bigram counts, length distribution and the fraction of labels without vowels. It assigns no malware probability. Conversion requires the documented subset and local rule IDs. The exporter checks validity at export time. Operators must withdraw expired rules. Validate on the intended engine in isolation.

### Packet adapters

Check the [packet decoder advisory](SECURITY.md) before processing captures. The 4.6.10 Wireshark release has known security issues. Until a fix or distribution backport is verified, use the core CLI on authorized JSON logs and avoid untrusted captures and wider monitoring.

Both self-tests are offline. The live adapter builds a fixed synthetic capture in memory. The saved-file adapter uses a private temporary synthetic file. Neither test sends packets. The real capture modes require explicit authorization.

```sh
python3 -I -S noxvante_pcap.py --self-test
python3 -I -S noxvante_live.py --self-test
```

For a saved capture, supply a local path to `python3 -I -S noxvante_pcap.py`. It selects UDP or TCP replies and stops above two million selected frames. Use small files on protected storage. The cap does not bound decoding work on unselected frames.

For a 45-second trial, start `python3 -I -S noxvante_live.py --trial`. During the trial use a second terminal for an approved lookup such as `dig -4 -b '0.0.0.0#53053' example.org`. The dig command sends an actual DNS query. The trial listens on Linux `any` for UDP source port 53 to destination port 53053. This is a port filter, not a process identity check.

For longer pilots, `--monitor --minutes 15` retains the same filter. Adding `--guest-dns` widens it to **all visible UDP source-port 53 traffic**, potentially including other users. Obtain authorization before widening capture. The monitor runs in the foreground with a default of 60 minutes and a maximum of 1,440. Ctrl+C requests a final drain. No background service is installed.

| Live output | Meaning |
| --- | --- |
| running | Cumulative selected and skipped frames, normally every 30 seconds after the initial heartbeat |
| summary or review | Aggregate for an interval with accepted data. One interval can contain several client windows |
| idle | No buffered eligible events. This does not prove complete sensor coverage |
| partial | First interval or an interval closed before its normal five-second grace elapsed |
| finished | Session totals. Do not add these to previous summaries |
| degraded, error or no_data | Check missing or positive drop counts, skips, rejects, permissions, load and clock stability before interpreting findings |

The pilot stops if a bucket exceeds 25,000 converted events or 12 MiB of encoded rows. These are limits on one buffer, not total memory guarantees. There is no packet replay after a crash. The live adapter uses the default behavior rule only. The same is true of the saved-file adapter. Neither loads a trained model or watchlist.

### Privacy and retention

- Native detection redacts client addresses and sample names by default. Counts, times, SIDs and digests may still be sensitive. Raw mode and hostname details expose identifiers. Converters and rules intentionally output names. Stable HMAC tokens remain linkable.
- The engine processes cleartext locally, including a temporary SQLite database. The monitor uses pipes, memory and private scratch under /dev/shm. Consider swap, VM snapshots, shell logs, backups and crash remnants. The live monitor does not write PCAPs.
- No live history is saved unless `--save` is present. The monitor creates a private locking directory even without saving. The optional file `~/.noxvante-rc-live/windows.jsonl` holds up to 288 interval records from the preceding 24 hours, pruned only at saved starts and writes. It omits the terminal drop report. It can persist while stopped. `--purge` removes only this candidate's history. The older monitor used another directory.
- Batch jobs can use a pinned recipient certificate for report encryption. Source data and intermediate files need separate protection. ECS-style and Splunk HEC-style exports are local review files. No SIEM credentials or transport are bundled.

## Validation and limitations

Run `sh ci/verify.sh --source` in a fresh source tree or `sh ci/verify.sh` in a clean signed lab bundle to rebuild and check the examples, application tests, simulated adapters, suffix comparison and selected secret signatures. See [the release record](docs/RELEASE.md) for evidence, environment and missing checks.

The optional batch ML component trains a six-feature supervised logistic model using separate training and later holdout clients. No fitted model ships. Scores are uncalibrated and do not change reviews. No LLM or cloud service is involved. [Supply-chain review](docs/SUPPLY_CHAIN.md) · [Methods](docs/METHODS.md) explains validation and [controls](docs/CONTROLS.md) describes feature selection and model handling.

| Limitation | Current response | Next engineering step |
| --- | --- | --- |
| Low-volume or successful-only activity | Treat silence as inconclusive | Evaluate longer windows, endpoint and connection correlation using independent labels |
| Benign bursts and shared resolvers | Verify attribution and service health | Calibrate by sensor and client class, measure false reviews per analyst day |
| Encrypted DNS, packet loss, TCP in live mode and out-of-scope records | Record coverage separately | Integrate approved endpoint or resolver logs and reconcile source counts |
| Fixed windows and restarts | Close files on aligned boundaries and mark partial observations | Test durable checkpoints, bounded late data and retry deduplication |
| Aggregate-only live findings | Preserve separately authorized source evidence where required | Evaluate short-lived investigation tokens and access-controlled pivots |
| Pinned dependencies and suffix drift | Record the exact tested snapshot | Review current upstream changes, rebuild, compare output and rescan |
| Unverified downstream systems | Keep outputs local | Validate EVE direction, Suricata rules, SIEM schemas and rollback on target hosts |

## License

NOXVANTE first-party code, documentation and synthetic examples are licensed under [Apache-2.0](LICENSE). See [NOTICE](NOTICE) for exclusions. The [idna sources](idna/LICENSE.md) retain BSD-3-Clause terms. The [Public Suffix List source](public_suffix_list.dat) retains [MPL-2.0](licenses/public_suffix.md). Preserve these notices and the covered source when redistributing. No third-party sensor binaries are included.
