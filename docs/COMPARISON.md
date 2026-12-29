# Design history and related tools

## What changed from the original program

The original single-file Python CLI combined a generator, date previews, a generator comparison table and an offline list analyzer. This is a redesign for defensive DNS triage. It has a different command interface and uses different evidence. The historical names below describe the input program. They make no assertion that it reproduced any particular malware sample.

| Original feature | Current behavior | Reason and trade-off |
| --- | --- | --- |
| generate | Removed from the release | Synthetic candidate names alone cannot establish what a client queried |
| Eight labeled implementations | Original labels were CryptoLocker, Conficker, Dyre, MurmurHash3-based, SipHash-like, Mersenne Twister, XorShift64 and LCG. No family emulation, seed processing or family classifier ships | No independent family reference vectors accompanied the program. Algorithm names do not validate attribution |
| Decimal, hexadecimal, text and date inputs, current date default, count and length range | Replaced by timestamped observations, client keys and explicit policy limits | Events can be traced to a sensor and replayed. There is no forecasting function |
| Four suffix pools named basic, extended, cctld and all | ICANN and PRIVATE suffix rules for grouping observed hosts | Pools selected endings. The new list finds site boundaries including multi-label suffixes |
| One row per candidate with name, suffix, full domain, length, entropy and HIGH/MED/LOW | Optional hostname details plus aggregate statistics. Reviews come from DNS evidence or curated indicators | The old score counted two length cutoffs, entropy and absence of adjacent vowels. Those weights lacked measured calibration |
| Plain list, CSV, JSON and optional text output | Native JSON Lines, summary JSON, TSV indicator exchange, rule text and optional SIEM files | Structured reports preserve reasons and provenance. No equivalent generated-domain CSV |
| schedule | Removed. The prior CLI previewed three names per date with daily, weekly and fixed 30-day steps | The fixed 30-day interval was not calendar-month scheduling. The new live timer controls observation only |
| compare | Original table compared 20 candidates per label, averages, high-risk count and a sample. Current replay compares rule settings with labeled outcomes | Statistical differences between generators do not measure detection quality |
| analyze | Retained with different semantics. The original used everything before the first dot, counting repeated input lines. The new parser validates bare hostnames, maps Unicode, deduplicates canonical hosts and measures the label immediately above the suffix | For www.example.co.uk the first label is www, while the site label is example. Distinct hosts under one site can still each contribute |
| Character and bigram rankings, entropy, mean length, length distribution and no-vowel share | Retained. Added occurrence counts in details, rejected input reasons, duplicate counts, distinct sites and suffix fallback counts | Values can change with the revised unit of analysis |
| Snort-labeled DNS export for up to 50 candidates, matching the name fragment | Replaced by reviewed, timed exact-name TSV and Suricata query rule text with SID, revision and exact length | Reduces substring ambiguity. Requires destination testing, collision checks and expiry handling |
| YARA rule matching any of up to 50 candidate fragments | Removed | File-content matching and DNS behavior require different evidence |
| Argument parser and basic file reads and writes | Linux zipapp, policy profiles, checked inputs, private create-only batch files, structured audit, fixture tests, inventories and operator documentation | Additional setup in exchange for repeatable decisions and explicit failure handling |
| No observed client traffic, live sensor or measured classification performance | Zeek, EVE subset, saved captures and a foreground pilot. Exact indicator matches, optional local supervised model, independent label input and evaluation | These features expand coverage. They do not establish operational sensitivity or specificity |

The original sample contained no approved external incident corpus, endpoint attribution, pretrained classifier or measured operational error rates. Its candidate generation and scheduling code are excluded from the package. Archived analysis outputs from that CLI cannot be compared directly with the new unit of analysis.

## Changes since 4.0.0

- The previously separate live and saved-capture adapters now pin the candidate executable. Mixing them with the older zipapp fails the identity check. Keep each release intact.
- The EVE parser accepts both the documented example value `answer` and the adapter value `response`. It rejects explicit negative QR flags and unknown direction strings. Version 3 and a single question remain required. The test covers both forms and the destination IP assumption.
- HMAC key files must have one link and mode 0400 or 0600. The saved-capture reader rejects final symlinks, reads the already opened file via stdin and checks its identity afterward. Use a trusted directory and a stream-readable capture.
- The live self-test builds a renamed synthetic fixture with the same boundary conditions in memory. Unknown loss statistics now trigger a degraded status. Unexpected saved history fields are refused. A separate history directory prevents mixing old reports.
- Third-party terms stay in the distribution. The executable contains the new LICENSE and NOTICE. Rebuilt artifacts have new hashes. Earlier signatures, external CI templates and historical reports are excluded.
- Existing policy schema 2 and summary schema 4 remain. Deploy the matching policy with the corresponding release. Version 3 policies and older three-column lists are incompatible.

## Changes in 4.1.0rc2

- NOXVANTE uses new executable and adapter names, service paths, integration keys and a separate private history directory. The previous installation remains independent.
- The updated suffix data and idna version can affect which observations group together. Replay an approved sample before migrating policy or model results.
- A fixed build inventory, component digests and signed manifest make substitutions easier to detect. The [supply-chain review](SUPPLY_CHAIN.md) explains which checks still depend on the operator.
- The batch worker now handles cancellation while it is acquiring temporary storage. An interruption test exercises both the scratch directory and staging file.

## Existing systems

This is a comparison of documented capabilities, with no head-to-head test on common data.

| System or method | Main signal or role | How it relates to NOXVANTE |
| --- | --- | --- |
| [Zeek dns.log](https://docs.zeek.org/en/current/reference/logs/dns.html) | Network observation with transaction fields and connection context | A potential upstream source. NOXVANTE reads a JSON subset and aggregates client windows. Keep Zeek for the broader context |
| [Suricata EVE](https://docs.suricata.io/en/suricata-8.0.9/output/eve/eve-json-format.html) and [DNS rules](https://docs.suricata.io/en/suricata-8.0.9/rules/dns-keywords.html) | Network inspection, structured DNS records and query matching | NOXVANTE can consume a reply subset and export reviewed name rules. Suricata is the independent sensor and rule engine |
| [Elastic DGA integration](https://www.elastic.co/docs/reference/integrations/dga) and [prediction rule](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/integrations/dga/command_and_control_ml_dns_request_predicted_to_be_a_dga_domain) | Trained DNS name predictions, ingest assets and anomaly jobs in Elastic | Appropriate for teams already operating that stack. NOXVANTE provides a local count-based baseline without a cluster or shipped classifier |
| [Pleiades](https://www.usenix.org/publications/login/december-2012-volume-37-number-6/detecting-and-tracking-rise-dga-based-malware) | Research system clustering unsuccessful resolution activity across hosts | NOXVANTE makes separate client-window decisions and does not cluster bots or infer command servers |
| [FANCI](https://www.usenix.org/conference/usenixsecurity18/presentation/schuppen) | Supervised classification of individual non-existent names | NOXVANTE scores window features in its optional model. Its rule decision and unit of evaluation differ |

Use NOXVANTE when an explainable local baseline and controlled replay are the priority. Use complementary endpoint and network sources for investigation. [MITRE DET0419](https://attack.mitre.org/detectionstrategies/DET0419/) describes additional process and connection correlation beyond this project. No ATT&CK certification or quantified coverage is implied.
