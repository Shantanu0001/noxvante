# Historical DNS replay on 1.0.2-dev

A maintainer replay on Kali using the development tree at `08e3929` reproduced the following outcomes from three direct CTU text downloads. The sample measures ingestion, review volume and quality controls. No live capture or independently labeled client windows were involved. The detector, suffix list and pilot policy were unchanged.

## Observations

| CTU capture | Log rows | Selected | Rejected by parser | Windows sent for review | Outcome |
|---|---:|---:|---:|---:|---|
| Normal 4 | 3,029 | 3,029 | 4 | 0 of 24 | Report produced |
| Botnet 25-3 | 2,680 | 2,673 | 0 | 17 of 17 | Report produced |
| Botnet 83-1 | 5,553 | 3,251 | 0 | Unavailable | Quality limit exceeded |

Of 11,262 rows, 8,953 met the input criteria. The two completed reports cover 5,698 accepted transactions. The analysis counts only observed, nonempty windows. Partial windows at capture edges are included. There is no imputation for silent periods.

- **Normal 4.** All four NXDOMAIN events involved single-label names. The parser rejected all four under its hostname rules. The 3,025 accepted transactions therefore contained no NXDOMAIN events. This is weak evidence about behavior on ordinary traffic with legitimate failed lookups.
- **25-3.** All 17 observed windows crossed both burst thresholds. The highest count in a single window was 199 distinct qualifying NXDOMAIN sites. Seventeen reviews from one client may reflect repeated activity from the same incident. Counting them as 17 confirmed infections would be misleading.
- **83-1.** The detector returned status 3 with the sole reason `missing` under `quality_limit`. The 170 unanswered transactions out of 3,251 gave a missing fraction of 5.229%, above the 5% ceiling. No report was published. The replay treats that specific refusal as a successful test of the guard. No detection outcome is assigned to this capture.

### Counts before parser rejection

| Capture | NOERROR | NXDOMAIN | SERVFAIL | Unanswered | Excluded before ingestion |
|---|---:|---:|---:|---:|---|
| Normal 4 | 2,865 | 4 | 68 | 92 | None |
| 25-3 | 14 | 2,654 | 0 | 5 | 7 outside port 53 |
| 83-1 | 2,318 | 735 | 28 | 170 | 134 outside port 53 and 2,168 non-UDP |

## Scope and method

The replay uses three historical Bro DNS logs from the [Stratosphere Laboratory at CTU](https://www.stratosphereips.org/). This is a convenience sample for testing ingestion and reporting. The two malware captures use trace-relative times. Their buckets are relative to each trace's own zero, with no assumed wall-clock alignment. Normal 4 uses epoch time. Each capture is processed separately.

1. Check the full source text, Bro field order and row count. Retain Internet-class A and AAAA queries using UDP to responder port 53. Preserve row order, decimal timestamps, original client and question. Carry both numeric and named response codes when present. A missing pair stays unanswered. Do not resolve any observed name.
2. Convert the selected fields to Zeek JSON Lines. Run the pinned zipapp in managed mode with the unchanged `deploy/pilot.toml`. Group by client and 300-second bucket with offset zero. Review a window if at least ten distinct qualifying sites returned NXDOMAIN and at least half of answered transactions returned NXDOMAIN. Watchlist and model are disabled. Missing replies are excluded from this ratio.
3. Check build and audit identity. For successful reports, compare input hashes, rejected records, window membership, response totals and review conditions against the inputs and reported site counts. For the withheld report, check the exact failure, ratios and absence of an output file. This checks response accounting independently and uses the detector's own site counts.

### Sources and integrity

| Public text log | Rows including metadata | SHA-256 of original log bytes |
|---|---:|---|
| [CTU-Normal-4-only-DNS](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-4-only-DNS/bro/dns.log) | 3,038 | `f6e1c0901a6ece922cf97c04ec138ec1b6189895bccba68c892ef17656f73e38` |
| [CTU-Malware-Capture-Botnet-25-3](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-25-3/bro/dns.log) | 2,689 | `a77b098db267af909b18fd1344a5a962424e1fdf6d0be56dc41543e993b24af1` |
| [CTU-Malware-Capture-Botnet-83-1](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-83-1/bro/dns.log) | 5,562 | `ca1018bb526cedc6f2c8119f3855dca2ce193a4c5b57e47fd389fdda17ecef76` |

The raw HTTPS bytes matched the pilot hashes and the LF-normalized text in all three cases. These are locally computed checksums. No publisher signature was verified. No raw data is bundled. The [offline runner](../ci/historical_replay.py) uses the same data and checks the converted hashes. See [operator instructions](../docs/OPERATIONS.md).

| Pilot artifact | SHA-256 |
| --- | --- |
| Standalone helper used for the direct download | `371902c805fa9bee658bcbefbd4ccbb56e071379b02a5e5a9bcb6c9644c56632` |
| Executable | `f2816012e36dc62b226f44c893457533cc49633bdc0a60b295d1fcc186dd0cc6` |
| SBOM | `5b7848ead8866397c8947cbc200991da8956b54a171a2a8a236cdeb8056f616a` |
| Pilot configuration | `901a31346813b8721a0c3e7bd7e5fe366793f8fffa648eabb305dc8a2d4f28c3` |
| Effective policy on both completed runs | `5fe6034148f22f74e20404c69c5d91820f4974db8fa9176faa32b27d440ede9b` |

## Accuracy remains open

Each selected trace covers one observed client. The same incident may span several windows. Capture descriptions cannot independently confirm the state of each client in each interval. In particular, the review counts alone cannot establish false-positive rate or recall. The withheld batch has no review count.

Use a separate holdout and [independent incident evidence](../docs/METHODS.md) for both reviewed and unreviewed windows. Keep unresolved cases separate. The current example policy requires at least 100 confirmed positive and 10,000 confirmed negative windows as well as confidence bounds and a local assessment of review costs. No field precision, recall, F1 or false-positive rate follows from this pilot.
