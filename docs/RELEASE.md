# Candidate review • 29 December 2026

## Decision

Hold the general release. This archive is suitable for private technical review and a controlled lab retest. Public research distribution and production approval require different evidence. A research publication can state the limits of the detector without claiming enterprise accuracy.

The separate laboratory ZIP uses a SHA-256 manifest signed with a one-time Ed25519 key. See [supply-chain review](SUPPLY_CHAIN.md). The archive includes source, a reproducibly built zipapp, two adapters, documentation, operator templates, a core component inventory and small synthetic examples. Live traffic, incident records, trained models, private keys, past signatures, screenshots, standalone captures and raw terminal logs are excluded. Some parser test strings could coincide with real names. The included public suffix data contains real public and private suffixes. Do not treat these names as indicators.

## Reproduce

For a Git checkout or source ZIP, run `sh ci/verify.sh --source`. The following commands are for the signed laboratory bundle only. Run from the root of a clean private copy. Preflight expects an exact tree with no local reports, caches or repository metadata. Use a trusted interpreter and a filesystem that permits executing the temporary adapter test stubs. The offline tests require no packet capture privileges.

```sh
python3 -I -S ci/preflight.py && sha256sum -c --quiet SHA256SUMS
sh ci/verify.sh
sha256sum -c --quiet SHA256SUMS
results=$(mktemp -d "$HOME/noxvante-evaluation.XXXXXXXX") &&
python3 -I -S dist/noxvante.pyz detect examples/dns.jsonl --config examples/replay.toml --watch examples/watch.tsv --truth examples/truth.jsonl --bootstrap 2000 --summary-only --output "$results/evaluation.json"
```

The last command deliberately returns **7** with a completed below-criteria assessment. Use a fresh output path on each run. The example watchlist expires at the start of 2030 UTC. The time-sensitive rule export will then require reviewed replacement fixtures and rebuilt evidence.

| Check | Observed on this build | Scope |
| --- | --- | --- |
| Unit and integration suite | 95 tests of the core and build process plus 23 adapter tests on each of Python 3.12.16 and 3.13.5 | Includes simulated capture and decoder executables, real zipapp and synthetic records. See [test names and results](../evidence/tests.txt) |
| Suffix boundaries | 30,473 test inputs and no disagreements with libpsl | Both use the same 10,637-rule snapshot. See [PSL results](../evidence/psl.json). Freshness is a different question |
| Frozen examples | Host details, labeled windows and exact rule text agree with source and executable | Regression checks, independent of actual incident validity |
| Load | Three identical output digests for 1,048,576 synthetic records per run. Approximately 52,880 events/s at the median | One shared Linux environment during concurrent validation. See [load results](../evidence/load.json). No live decode, transport or analyst workload included |
| Reliability exercise | 48 accepted and 12 deliberately rejected jobs, 26,000 events per job | The rejected cases exceeded missing-response limits. See [repeat results](../evidence/repeat.json) |
| Labeled example | 2 true positives, 1 false positive, 4 true negatives, 1 false negative | [Evaluation](../evidence/research.json) uses a three-site threshold and synthetic watchlist. All five qualification criteria fail |

The scripted example has three positives and five negatives. The policy requires at least 100 and 10,000 respectively, lower Wilson bounds of 0.80 for recall and precision and an upper bound of 0.001 for false-positive rate. The criteria are examples chosen for this exercise. No operational error rate follows. The synthetic audit stream in evidence/ecs-audit.jsonl is a monitor test input.

The 23 adapter tests include partial-line streaming, input rejection, window boundaries, overload, lost counters, shutdown, retention, offline link refusal, pins and history controls. They use stand-ins for Dumpcap and TShark. Recheck real command compatibility before deployment.

## Additional operator validation

A separate Linux VM trial on 29 December 2026 reproduced the 118 checks with Python 3.14.11, confirmed the executable digest and ran the two adapter self-tests with the installed TShark. A 45-second trial captured three visible DNS replies on the designated lab port. Three were accepted, with no skips, rejections, reported drops or reviews. The session ended automatically. Three replies cannot reach the ten-site threshold. The test establishes basic capture compatibility only.

The trial used Wireshark tools 4.6.10. See the [security notice](../SECURITY.md) before using those tools. The source ZIP carries updated documentation, while the separately signed lab ZIP retains its original documentation. Both refer to the same executable. The source ZIP has no bundled release signature.

## Integrity checks

The release check compares the extracted files with the build tree, verifies the Ed25519 signature, checks each payload hash, rebuilds the executable in memory and compares the result with the packaged bytes. Separate negative tests change one item at a time in a disposable extracted copy. Preflight must refuse every change to the signature, manifest, public key, README, vendored idna source and zipapp. It must also reject the addition of an unexpected file. These tests check accidental or unauthorized changes after assembly. A compromised publisher or build host could sign malicious content.

## Before a public tag

1. Confirm ownership and authority to license all first-party content. Review [LICENSE](../LICENSE) and [NOTICE](../NOTICE). Verify a private reporting channel and state the maintained versions. Apply hosting and contribution policies separately.
2. Recheck [idna 3.22](https://pypi.org/project/idna/3.22/) and the [suffix list](https://publicsuffix.org/list/) against the reviewed inputs. The lock and comparison procedure are in the supply-chain review. Rebuild the inventory and refresh the pins, tests and signed manifest after any change.
3. Run maintained secret, code, dependency and target-OS advisory checks against the approved tree, nested executable and eventual repository history. The inventory describes the zipapp. It excludes the OS, interpreters, sensor binaries and separately run tools. Review TShark, Dumpcap, Python, SQLite and OpenSSL separately. The offline pattern check cannot prove the absence of secrets or vulnerabilities.
4. In a disposable Kali environment run both adapter self-tests, then a permission-scoped capture trial. Confirm no unexpected files, record the adapter and sensor versions and compare counts with a separate approved observation. Verify graceful shutdown and loss reporting. Compare a known client query and reply against real Zeek and EVE output for any claimed sensor support.
5. Review the final file list, regenerate the manifest in an isolated build, extract again and rerun verification. Sign the final artifact and tag using the publisher's own release process. Distribute the verification identity independently. No recipient should trust a key merely because it is inside the same download.

## Before operational use

- Run the [Suricata offline test](../ci/suricata_check.py) against a lab configuration with local EVE alerts and all external outputs disabled. Verify exact matches, rule expiry handling, SID allocation and overhead. The optional test never transmits the synthetic queries.
- Verify the one-shot systemd unit and rollback on the intended host. No service was installed. Exercise SIEM parsing, deduplication and alert routing separately.
- Collect lawful, representative sensor data with independent case outcomes for positive and negative client windows. Include quiet periods and known benign failure bursts. Score a later, client-separated holdout. Report support, confidence intervals, missed cases, false reviews per day and labor cost.
- Test crashes, full storage, restart behavior, permissions, patch drift and collection gaps over a sustained pilot. Record ownership and an approved rollback decision. Reassess after changes.

## Technical references

- [NIST SP 800-218, Secure Software Development Framework](https://csrc.nist.gov/pubs/sp/800/218/final) informs the release checklist. No compliance assessment was performed.
- [Wireshark Dumpcap](https://www.wireshark.org/docs/man-pages/dumpcap.html) and [TShark](https://www.wireshark.org/docs/man-pages/tshark.html) describe the capture pipe and field extraction.
- [Suricata 8.0.9 EVE DNS examples](https://docs.suricata.io/en/suricata-8.0.9/output/eve/eve-json-format.html) illustrate the answer spelling. [Related systems](COMPARISON.md) identifies sources for the architectural comparison.
- [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0) and [Mozilla MPL FAQ, Q13](https://www.mozilla.org/en-US/MPL/2.0/FAQ/) describe the independent terms used in this distribution.
