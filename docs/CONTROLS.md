# NOXVANTE 1.0.2-dev security and data controls

## Privacy and access

**detect** defaults to redacted windows. The worker still processes the original IPs and hostnames locally. With --config, disclosure is fixed by the policy. Interactive use can select --privacy raw or --privacy token. Use a restricted service account, keep the source logs under their existing access controls and review the aggregate output before distribution. A person with access to the raw logs can run their own copy. This CLI is not an authentication boundary.

| Mode | What appears in a detection window |
| --- | --- |
| redacted | Counts, reasons, time boundaries, lowest matched SID and optional model score. No client address or sample names |
| token | Same fields plus HMAC-SHA-256 tokens, with separate input prefixes for client and DNS identifiers |
| raw | Client address and selected hostname examples. Restrict to an authorized investigation |
| --summary-only | No individual windows. The report still includes hashes, quality counts and policy parameters |

Token mode requires --token-key pointing to an existing file containing exactly 32 cryptographically random bytes owned by the worker with one link and mode 0600 or 0400. Provision it using the local secret manager. Do not enter key bytes on the command line. Separate keys by tenant and investigation. Stable tokens can link activity and should be regarded as pseudonymous. Rotation breaks continuity. No keys, sample secrets or real indicators are shipped.

Detection privacy settings do not hide the names in **analyze --details**, **rules** or **convert**. These outputs deliberately contain hostnames. An analysis summary also contains character statistics. Keep raw inputs, temporary storage and backups on volumes with appropriate encryption and retention. Policy pins and SHA-256 values reveal file equality.

## Encrypted reports

Provide an approved RSA encryption certificate in PEM form. Your PKI owner must validate its identity, validity period, purpose, trust chain, revocation status and minimum key size before approval. For managed jobs, set recipient_sha256 to the approved SHA-256 of the exact PEM file and add --recipient /path/to/recipient.pem. A missing or changed certificate stops the job. The interactive equivalent is below. Supply RECIPIENT_PIN from a trusted channel.

```sh
python3 -I -S dist/noxvante.pyz detect examples/dns.jsonl --all --recipient recipient.pem --recipient-pin "$RECIPIENT_PIN" --output noxvante_demo.cms
```

The Linux worker invokes /usr/bin/openssl with a pinned certificate, checks expiration and pipes report bytes directly into CMS AES-256-GCM encryption with RSA-OAEP. The recipient’s private key stays outside the worker. The staged report contains ciphertext. Keep the source and SQLite volume protected separately. OpenSSL can buffer the message, so test the largest expected export within your memory limit. The encrypted file cannot establish the sender’s identity. The release signature authenticates the checksum manifest. Individual reports require separate authentication.

Decrypt only on the approved receiving host. Use OpenSSL CMS with -decrypt -binary -inform DER, the recipient certificate and its protected private key. Decrypt into a fresh private staging file and only publish or read after successful authentication and process exit. A failed decryption can leave partial bytes. Never pipe unverified bytes into an incident system.

## Threat intelligence

The examples below use the **1.0.2-dev source build** and synthetic records. Use only reviewed data on approved systems. The published 1.0.1 converter can drop MISP distribution restrictions. Keep any previously converted lists and rules private until the data owner checks their original sources and destinations.

### Approve an internal MISP watchlist

The converter supports local detection inside one organisation. The event owner, creator, approved audience and requested audience must all identify that organisation by UUID. This is a deliberately narrow export profile. Obtain a reduced event and an independent approval from the authorised data owner. Never strip tags, change distribution values or remove unsupported fields just to pass validation.

Run the fixture from a verified source checkout. Use the approval below only with its matching example.

```sh
(
  set -eu
  umask 077
  out=$(mktemp -d "$HOME/noxvante-intel.XXXXXXXX")
  python3 -I -S dist/noxvante.pyz convert examples/misp.json \
    --source misp --owner lab --valid-from 2026-01-01T00:00:00Z \
    --valid-until 2030-01-01T00:00:00Z \
    --audience-org 1f08c406-dff7-4fb5-849b-b16315ff42cd \
    --misp-approval examples/misp-approval.json --output "$out/lab-misp.tsv"
  sha256sum "$out/lab-misp.tsv"
  python3 -I -S dist/noxvante.pyz detect examples/dns.jsonl \
    --watch "$out/lab-misp.tsv" --summary-only
)
```

Expect one exact watchlist match. For operational use, verify the [approval](../examples/misp-approval.json) through an authenticated channel and keep it read-only to the worker. An operator who controls both files can fabricate an approval. The CLI checks agreement and cannot authenticate a reviewer or recipient. The local owner label alone grants no authority.

- The approval is a JSON object of at most 8 KiB with exactly the example keys. Use integer schema 1 and scope `internal-detection`. Bind the exact input SHA-256, lowercase audience UUID, owner and both UTC validity strings. Any input change requires a fresh review. The dates govern observation matching, including historical replay. Review current permission independently before each use.
- Follow the [reduced event](../examples/misp.json) exactly. Use a single event with a UUID, UUID-only Org and Orgc objects, explicit distribution and a list of domain or hostname attributes. Each needs its own UUID, distribution, value, local SID and revision, and boolean `to_ids` set to true. Optional Tag and event Object lists must be empty. Optional deleted and attribute disable_correlation fields must be false. Unknown fields stop conversion.
- The [MISP core format](https://www.misp-standard.org/rfc/misp-standard-core.html) defines the distribution codes. Use strings `"0"` through `"3"` for organisation, local community, connected communities and all communities respectively. The narrower parent or attribute restriction applies. An attribute may also inherit with `"5"`. Even a broad source remains limited to internal detection here. The offline worker rejects sharing groups (`"4"`), embedded group objects, missing distribution and any supplied sharing_group_id other than `"0"`. Group membership requires separate upstream review.
- Require a fresh private output file. Retain its complete header and per-SID comments with the seven-column data. They record source and approval digests, event and audience IDs, and the declared and effective distribution codes. Keep the TSV digest with the protected original and approval. Reconcile revocations and changes before reuse. Do not publish examples derived from operational feeds.
- The rules command rejects any watchlist containing a `misp:` source ID, including older converted lists. The detector reads the seven columns and ignores comments. It cannot enforce access controls on copied files, reports, downstream exports or rewritten source IDs. Restrict these to the same authorised audience and recheck all derived data on withdrawal.

### STIX and shared watchlist checks

```sh
python3 -I -S dist/noxvante.pyz convert examples/stix.json --source stix --owner lab --output lab-stix.tsv
```

- STIX accepts an indicator-only 2.1 bundle with a single exact domain-name equality per pattern. Each indicator must have valid_from and valid_until, and must not be revoked or explicitly marked. Resolve different versions, withdrawals and provenance upstream. Values use UTC timestamps ending in Z with whole-second precision.
- Both formats require a non-nil, hyphenated source UUID. STIX requires the indicator-- prefix. Conversion normalizes UUIDs to lowercase before checking duplicates.
- Both formats require local integer x_noxvante_sid and x_noxvante_rev assignments. These are local extensions. Raw vendor exports may need review and transformation. Source files are limited to 8 MiB. A rejected entry stops the import. A successful conversion records the source digest. The operator approves the resulting TSV separately.
- Each seven-column TSV row is valid from its first epoch second up to, but excluding, its end second. The full window must fit. An interval starting or ending partway through a window can miss that window. Expiry is evaluated at observation time for historical replay and at export time for rules. The downstream engine cannot withdraw a rendered rule on its own.
- The watchlist hash in the policy covers exact TSV bytes. Disabling the watchlist enforces its absence. Preserve the register to resolve SIDs. Only the smallest matched SID is shown in a window. Use the source for the full match set.

## Local SIEM files and aggregate monitoring

```sh
python3 -I -S dist/noxvante.pyz detect examples/dns.jsonl --config examples/replay.toml --watch examples/watch.tsv --layout ecs --output alerts.ndjson
python3 -I -S dist/noxvante.pyz detect examples/dns.jsonl --config examples/replay.toml --watch examples/watch.tsv --layout hec --output events.ndjson
python3 -I -S deploy/monitor.py --max-review-fraction 0.50 < evidence/ecs-audit.jsonl
```

ECS-style records use @timestamp and an alert event, with application-specific fields under noxvante. HEC envelopes contain time, sourcetype and event. The timestamp is the beginning of the observation window. Both files contain reviews only. Inspect the terminal JSON audit event for success and counts. Empty output is possible. Validate parser mappings, time zones, permissions, retry deduplication and redaction in staging before configuring your existing collector. No uploader, embedded token, external request or autonomous response action is included.

Feed the monitor one bounded period of trusted detect audit lines on stdin. It exports aggregate Prometheus gauges. Keep sensors, builds and policies separate. The sample above is an older audit fixture. For new deployments use the [audit migration procedure](OPERATIONS.md) and add `--require-current`. A healthy stream exits 0. Attention exits 1 with gauges. A malformed or mixed stream exits nonzero without gauges. Alert on missing metrics as well as attention. The platform manages collection, access, retention and paging.

Detection audit schema 2 records a version and run ID on each event. Completed runs carry the sensor, build kind, build SHA-256, effective policy SHA-256, input SHA-256 and, for managed jobs, the original TOML SHA-256. The zipapp digest describes the archive on disk. A source run hashes application modules and IDNA sources separately from the policy. The policy digest uses sorted compact JSON with defaults resolved. It covers sensor, window parameters, managed settings, suffix data, IDNA version, watchlist and model identities, output options, recipient pin, strict mode and evaluation settings. It omits file paths, token keys and per-batch label contents. Keep different cases, token keys and label sources separate. Protect the installation and logs independently. An audit digest can link jobs and gives no proof of the writer's identity.

The monitor requires consistent schema and version across the stream. Completed runs must also agree on build, sensor, effective policy and managed configuration digest. A TOML comment change therefore starts a new stream even when effective settings match. Keep legacy records separate. The compatibility reader accepts one legacy unmanaged completion or compatible managed completions. Legacy data cannot establish matching builds or full exclusion counts. Check `coverage_available` and `input_digests_available` before interpreting totals.

## Machine learning in shadow mode

The optional supervised model is an L2-regularized binary logistic regression. It uses log event count, NXDOMAIN fraction, missing fraction, distinct hostname fraction, log distinct failed sites and other-response fraction. It consumes no raw hostname text, client identity or watchlist hit as a model feature. An absent NXDOMAIN denominator maps to zero with missingness represented separately. Training uses only early-period means and scales, 100 fixed full-batch gradient steps, learning rate 0.2 and penalty 0.01 excluding the intercept. It requires no model download.

```sh
python3 -I -S dist/noxvante.pyz detect study.jsonl --truth judgments.jsonl --fit-until "$SPLIT_EPOCH" --output candidate.json
python3 -I -S dist/noxvante.pyz detect later.jsonl --truth later-judgments.jsonl --model candidate.json --model-pin "$APPROVED_MODEL_SHA256" --summary-only
```

The split must align to a window boundary. Early and late periods must have disjoint client addresses, at least ten distinct clients per partition and at least ten windows per class in each. These are mechanical minima, not evidence of statistical power. Cap the exercise at 100,000 windows and plan memory for in-process feature arrays. Exclude shared infrastructure and reserve a separate later acceptance cohort. The software cannot infer whether event labels are correct or whether source data was reused outside this training call.

Training writes a numeric JSON artifact with holdout and baseline confusion counts, source digests and feature settings. The baseline_policy field records window settings, site and ratio thresholds, application version, watchlist SHA-256 or disabled, and managed policy SHA-256 or null for an interactive run. These fields explain the baseline comparison and do not change model scoring. No executable object serialization is used. For managed scoring set model_sha256 to the reviewed digest and add --model candidate.json. The loader checks the digest, dimensions, numeric bounds, sensor, window parameters, suffix snapshot and IDNA version. A valid score at or above 0.5 sets a shadow flag. The largest term identifies one contribution by absolute magnitude. This score is uncalibrated. It never decides whether a window enters the review queue or passes the operational screen. Use --all on native output to study disagreements. The fit command produces a model rather than a qualification decision. An exit of zero after fitting is not deployment approval.

## Retention

deploy/retention.py is an optional, separate tool. It defaults to preview. Give it an owner-only dedicated outbox and an approved integer retention interval in days. Only private regular files owned by the worker, with one link, names such as noxvante_batch001.jsonl or noxvante_batch001.cms and modification times older than the cutoff qualify. The development service requires the prefix `noxvante_` followed by 1 to 100 ASCII letters, digits or underscores. The service appends `.jsonl`. Use full option names. Abbreviated flags such as `--app` are rejected.

```sh
python3 -I -S deploy/retention.py /var/lib/noxvante/outbox --days 30
```

Check that `scanned` equals `eligible` plus `skipped`. Each skipped entry counts once under the first applicable `skip_reasons` key in this order.

| Key | What to check |
| --- | --- |
| `name` | Unsupported basename or extension. Expect feed metadata and partition reservations here in a partition store. Preserve them. Review legacy reports independently. |
| `non_regular` | Directories, symlinks or special files |
| `links` | More than one hard link |
| `owner` | File belongs to a different account |
| `permissions` | Group or other permission bits are set |
| `within_retention` | Modification time is at or after the cutoff |

The summary omits filenames. A successful preview can include skipped entries. Compare counts with an independent inventory and investigate unexpected skips before any removal. The preview does not lock the directory or bind a later run to a fixed file list. Each run computes its own cutoff.

Thirty days is an example. After retention approval and review of legal holds, --apply removes matching files irreversibly. Use an exclusive maintenance window, isolate held evidence, and ensure only trusted processes can write to the directory. The helper does not manage inputs, application logs, models, backups or SIEM copies. It was tested only on disposable fixtures.
