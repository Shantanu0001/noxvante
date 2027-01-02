# NOXVANTE 1.0.2-dev · Unreleased source validation

## Scope

The development build restricts MISP conversion to approved internal detection and blocks rule export from MISP rows. The [published 1.0.1 record](https://github.com/Shantanu0001/noxvante/blob/v1.0.1/docs/RELEASE.md) describes a different build. The default detection thresholds and runtime dependencies are unchanged. Results below cover synthetic examples, regression checks and three historical DNS traces. No independently labeled traffic corpus was available to establish field accuracy. Keep a human reviewer between any alert and operational action.

## Reproduce

There are no signed distribution assets for this development build. Run these commands from a fresh source directory. The evaluation writes to a private directory outside the checkout.

```sh
sh ci/verify.sh --source
python3 -I -S dist/noxvante.pyz --version
results=$(mktemp -d "$HOME/noxvante-evaluation.XXXXXXXX") &&
python3 -I -S dist/noxvante.pyz detect examples/dns.jsonl --config examples/replay.toml --watch examples/watch.tsv --truth examples/truth.jsonl --bootstrap 2000 --summary-only --output "$results/evaluation.json"
```

The last command deliberately returns **7** with a completed below-criteria assessment. Use a fresh output path on each run. The example watchlist expires at the start of 2030 UTC. The time-sensitive rule export will then require reviewed replacement fixtures and rebuilt evidence.

| Check | Observed on this build | Scope |
| --- | --- | --- |
| Unit and integration suite | 190 core and integration tests plus 29 adapter tests on each of Python 3.12.16 and 3.13.5 | Includes simulated capture and decoder executables, real zipapp and synthetic records. See [test names and results](../evidence/tests.txt) |
| Suffix boundaries | 30,473 test inputs and no disagreements with libpsl | Both use the same 10,637-rule snapshot. See [PSL results](../evidence/psl.json). Freshness is a different question |
| Frozen examples | Host details, labeled windows and exact rule text agree with source and executable | Regression checks, independent of actual incident validity |
| Load | Three identical output digests for 1,048,576 synthetic records per run. Median of 34,131 events per second | One shared Linux environment. See [load results](../evidence/load.json). No live decode, transport or analyst workload included |
| Reliability exercise | 48 accepted and 12 deliberately rejected jobs, 26,000 events per job | The rejected cases exceeded missing-response limits. See [repeat results](../evidence/repeat.json) |
| Labeled example | 2 true positives, 1 false positive, 4 true negatives, 1 false negative | [Evaluation](../evidence/research.json) uses a three-site threshold and synthetic watchlist. All five qualification criteria fail |

The scripted example has three positives and five negatives. The policy requires at least 100 and 10,000 respectively, lower Wilson bounds of 0.80 for recall and precision and an upper bound of 0.001 for false-positive rate. The criteria are examples chosen for this exercise. No operational error rate follows. The synthetic audit stream in evidence/ecs-audit.jsonl exercises legacy compatibility.

The monitoring tests run the rebuilt detector. A synthetic EVE stream with 202 lines reports two replies, 100 requests and 100 non-DNS rows even when the ECS file is empty. Processing the same 26 Zeek records twice yields two completions, one repeated input and eight windows. These checks exercise reporting and do not measure sensor loss.

The 29 adapter tests include all 4,096 response codes, malformed fields, a threshold regression, partial-line streaming, input rejection, window boundaries, overload, lost counters, shutdown, retention, offline link refusal, pins and history controls. They use stand-ins for Dumpcap and TShark. Recheck real command compatibility before deployment.

The service tests check template arguments and run the helper and detector directly on disposable inputs. They cover both sensor profiles, mismatches and retention. Validate the installed unit and scheduler separately on the target host.

## Packet validation

A separate [Suricata 8.0.9 replay](../evidence/suricata.md) checked two exact matches, two negative controls, EVE v3 reply ingestion and audit reconciliation on synthetic inputs. The hosted checks exercise the replay assertions without starting Suricata.

The [offline comparison](../evidence/sensors.md) matched four replies and one redacted watchlist window across Zeek 9.0.2, Suricata 8.0.9 and TShark 4.6.10. A separate query-only Zeek replay verified missing-response accounting and refusal to publish under the managed policy.

The optional [historical pilot](../evidence/historical.md) reproduced 0 reviews in 24 observed windows on CTU Normal 4 and 17 in 17 on CTU Botnet 25-3. The managed policy withheld the 83-1 report because 170 of 3,251 responses were missing. The source descriptions cannot establish individual window labels.

The automated tests use simulated capture programs and synthetic data. A live TShark and Dumpcap trial remains a separate deployment check on a patched host. See [SECURITY.md](../SECURITY.md) for the Wireshark advisory. No live decoder benchmark or production deployment is claimed.

## Before a public tag

1. Confirm ownership and authority to license all first-party content. Review [LICENSE](../LICENSE) and [NOTICE](../NOTICE). Verify a private reporting channel and state the maintained versions. Apply hosting and contribution policies separately.
2. Recheck [idna 3.22](https://pypi.org/project/idna/3.22/) and the [suffix list](https://publicsuffix.org/list/) against the reviewed inputs. The lock and comparison procedure are in the supply-chain review. Rebuild the inventory and refresh the pins, tests and release manifest and signature after any change.
3. Run maintained secret, code, dependency and target-OS advisory checks against the approved tree, nested executable and eventual repository history. The inventory describes the zipapp. It excludes the OS, interpreters, sensor binaries and separately run tools. Review TShark, Dumpcap, Python, SQLite and OpenSSL separately. The offline pattern check cannot prove the absence of secrets or vulnerabilities.
4. In a disposable Kali environment run both adapter self-tests, then a permission-scoped capture trial. Confirm no unexpected files, record the adapter and sensor versions and compare counts with a separate approved observation. Verify graceful shutdown and loss reporting. Compare a known client query and reply against real Zeek and EVE output for any claimed sensor support.
5. Review the final file list, regenerate the manifest in an isolated build, extract again and rerun verification. Sign the final artifact and tag using the publisher's own release process. Distribute the verification identity independently. No recipient should trust a key merely because it is inside the same download.

## Before operational use

- Run the [offline Suricata replay](OPERATIONS.md) with the target engine and record the results. Verify exact matches, rule expiry handling, SID allocation and overhead. The optional test never transmits the synthetic queries.
- Verify the one-shot systemd unit and rollback on the intended host. No service was installed. Exercise SIEM parsing, deduplication and alert routing separately.
- Collect lawful, representative sensor data with independent case outcomes for positive and negative client windows. Include quiet periods and known benign failure bursts. Score a later, client-separated holdout. Report support, confidence intervals, missed cases, false reviews per day and labor cost.
- Test crashes, full storage, restart behavior, permissions, patch drift and collection gaps over a sustained pilot. Record ownership and an approved rollback decision. Reassess after changes.

## Technical references

- [NIST SP 800-218, Secure Software Development Framework](https://csrc.nist.gov/pubs/sp/800/218/final) informs the release checklist. No compliance assessment was performed.
- [Wireshark Dumpcap](https://www.wireshark.org/docs/man-pages/dumpcap.html) and [TShark](https://www.wireshark.org/docs/man-pages/tshark.html) describe the capture pipe and field extraction.
- [Suricata 8.0.9 EVE DNS examples](https://docs.suricata.io/en/suricata-8.0.9/output/eve/eve-json-format.html) illustrate the answer spelling. [Related systems](COMPARISON.md) identifies sources for the architectural comparison.
- [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0) and [Mozilla MPL FAQ, Q13](https://www.mozilla.org/en-US/MPL/2.0/FAQ/) describe the independent terms used in this distribution.
