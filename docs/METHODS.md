# Data and evaluation

## Input boundaries

Use UTF-8 lines up to 65,536 bytes including the terminator. Blank and # comment lines are ignored. The first line may carry a UTF-8 BOM. A dash selects stdin once in interactive mode. File readers require regular files and reject final symlinks. Managed detection requires named inputs, a complete TOML policy and a new output path. Command-line sensor and threshold overrides are rejected in managed mode.

**analyze** accepts a bare hostname per line. Lowercase ASCII, one optional root dot and UTS #46 mapping for Unicode are applied before suffix lookup. Host labels use letters, digits and internal hyphens. Invalid A-labels, numeric final labels, IPs, URLs, service records with underscores, single labels and bare suffixes are outside this profile. Each unique hostname contributes one site label to the character, bigram, length and empirical Shannon entropy summaries. Different subdomains of one site can contribute separately. The --details switch emits one line per canonical hostname and then the summary. Encoded international names can distort lexical comparisons.

**detect** accepts one of two explicit sensor contracts.

| Sensor | Required fields and interpretation | Coverage |
| --- | --- | --- |
| zeek | Numeric Unix seconds in ts, with decimal precision preserved until flooring, IP in id.orig_h, hostname in query. Integer rcode and/or text rcode_name. Purely numeric text names are rejected. Missing responses are counted separately | One accepted DNS transaction per row. A query without an observed reply can still match the watchlist |
| eve3 | ISO timestamp with timezone, dest_ip, event_type=dns, dns.version=3, dns.type=answer or response, dns.rcode and exactly one dns.queries entry with rrname | One accepted reply per row. Non-DNS records and requests are excluded. Lost replies are invisible and a missing fraction of zero cannot establish coverage |

Feed unmodified sensor fields. Check the endpoint direction against a known client before relying on any EVE source. The parser treats dest_ip as the client. Do not use it for older EVE versions or normalized records that swap endpoints. Prefer DNS-only EVE files. Oversized records are rejected before JSON parsing. Verify packet and transaction loss independently. Never concatenate duplicate observations from two sensors. The CLI does not deduplicate repeated log rows. Missing names, reverse lookups, malformed objects and unsupported multi-question responses can affect measured coverage. Use DNS hostname extracts with documented filtering. Check the exclusion and rejection counters. --strict or --truth aborts on a rejected record.

### DNS response and opcode checks

Both packet adapters combine the [TShark fields](https://www.wireshark.org/docs/dfref/d/dns.html) using [RFC 6891 section 6.1.3](https://www.rfc-editor.org/rfc/rfc6891.html#section-6.1.3). The full code is 16 times the upper octet (`dns.resp.ext_rcode`) plus the four header bits (`dns.flags.rcode`). An empty extension field contributes zero. A missing column, repeated values, malformed numbers or out-of-range values cause the adapter to skip the row.

Only full codes 0 and 3 count as NOERROR and NXDOMAIN. For example, header 3 with extension 1 yields RCODE19. It counts in the answered denominator and contributes nothing to the NXDOMAIN numerator.

For Zeek and eligible EVE replies, an omitted opcode defaults to zero. A supplied `opcode` (EVE `dns.opcode`) must be the JSON integer 0. Booleans, floats, strings and null count as `bad_opcode`. Nonzero integers count as `non_query_opcode`.

Zeek accepts an integer `rcode` from 0 through 4095. A missing or null code leaves the text name to determine the result. An absent, null or dash `rcode_name` leaves the number to determine it. If both are unavailable, the response is missing. EVE requires response text in `dns.rcode`.

Names are case-insensitive. The parser recognises the [IANA DNS RCODE names](https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml) for 0–11 and 16–23, including BADVERS and BADSIG for 16. For [Zeek compatibility](https://docs.zeek.org/en/current/scripts/base/protocols/dns/consts.zeek.html), it also accepts BADSIG paired with 3842 and unassigned-11 through unassigned-15 paired with their respective numbers. The form `RCODE<n>` accepts 0 through 4095 without leading zeros. For example, RCODE3 counts as NXDOMAIN and RCODE0 as NOERROR. Plain decimal strings are invalid.

A number and a supported name must agree even when both represent errors other than NXDOMAIN. For example, 2 means SERVFAIL and conflicts with REFUSED. Unknown mnemonics count as `unsupported_rcode_name`. An invalid name format counts as `bad_rcode_name`. An invalid number counts as `bad_rcode`.

## Window definitions

Start = floor((integer Unix seconds − offset) / seconds) × seconds + offset. Windows include start and exclude end. Group by client IP and start. Each accepted NXDOMAIN event increases the numerator. Every accepted reply including NOERROR, SERVFAIL and other codes increases the denominator. No replies yields null. NOERROR alone does not imply a returned address. The distinct-site count uses one label above the prevailing suffix, including PRIVATE rules. The implicit fallback contributes to the event ratio and stays outside the explicit-site threshold.

A burst requires both the site count and event fraction to meet their configured minima. A full canonical watchlist hostname match independently requests review. The two reason counts may overlap. Raw reports contain the first matching hostname in sort order. The lowest matched SID is a separate aggregate and can refer to a different hostname. Redacted reports remove IPs and sample hostnames. Native detection output ends with the summary. SIEM exports omit that summary. --all includes unflagged windows and --summary-only suppresses per-client records.

**rules** takes seven tab-separated columns in order. Supply SID, revision, exact hostname, valid-from and valid-until as integer Unix seconds, owner and source reference. Lines beginning with # are comments. Use locally allocated SIDs from 1,000,000 through 2,147,483,647 and positive revisions up to 2,147,483,647. Each hostname and SID must be unique. Track owner, source, expiry and withdrawals externally. A watch entry only matches if the entire observation window lies within its validity interval. The rule exporter rejects inactive indicators at export time. Remove or reload deployed rules before expiry. Review every list before pinning its byte digest. The exporter targets the Suricata DNS query buffer with full content, nocase and exact byte length. Snort and YARA export are outside this release.

## Policy interpretation

deploy/pilot.toml and deploy/eve.toml use an illustrative 300 seconds, 10 sites and 0.50 response fraction. The examples/replay.toml policy uses three sites and a fixed example list. Every key is required. max_lines and max_bytes apply to each data source separately, including ignored rows. The rejection denominator is accepted plus rejected. Missing and fallback fractions use accepted events. A value strictly above a quality ceiling aborts publication. The 1% rejection ceiling may be too strict for raw logs with reverse lookups. Define the intended population before changing it.

## Research protocol

1. Decide what counts as an incident, define a review budget and record the observation unit. Freeze the suffix list, watchlist, threshold policy, source selection and time range. Hash the original inputs.
2. Tune on an earlier period. Reserve a later period, different clients and, where known, previously unseen malware families for final evaluation. Report results per site, sensor and client population. Separate development from evaluation. Do not select thresholds from the eight-window fixture.
3. Produce one truth record per observed client window using separate endpoint and incident evidence. Example line: `{"start":1798329600,"client":"192.0.2.1","label":1}`. Label 1 means independently verified positive, 0 confirmed negative. Review unflagged windows too. Omit unresolved cases only in a separately documented cohort with complete coverage. Quantify exclusions. Unresolved never means benign.
4. Reproduce the same policy with --truth and --summary-only. Duplicate, missing, extra and misaligned keys fail. TP, FP, TN and FN are reported for burst, exact and combined review. Precision = TP/(TP+FP), recall = TP/(TP+FN), false-positive rate = FP/(FP+TN). Undefined rates are null.
5. Managed evaluation compares the lower two-sided 95% Wilson bounds for precision and recall and upper bound for false-positive rate against the policy, plus minimum positive and negative counts. Undefined metrics fail. These checks are screening criteria. The program cannot establish label independence, model drift, sampling representativeness or acceptable business impact.
6. For correlated client windows use --bootstrap 2000. This resamples whole client IPs with replacement, retaining their window counts and recomputing combined metrics. It reports linear 2.5th and 97.5th percentiles, defined replicate counts and the fixed simulation seed. Intervals are withheld below two clients or below 95% defined replicates per metric. The cap is 50 million client draws. Small samples can give uninformative or degenerate bootstrap intervals. Shared resolvers, client address rotation and common outages may require a separate site/day analysis. The bootstrap is diagnostic and does not change the Wilson screen.
7. Measure actual reviews and analyst time per day, false alerts per 10,000 confirmed negatives, missed incidents and sensor quality. Compare a half-window shift with independently realigned labels. Do not pool overlapping observations. Approve only against a documented local review budget and error tolerance.

The fixture intentionally gives one false alert at client .5 and one missed case at .6. Client .4 matches the list despite a successful DNS reply. With 2,000 bootstrap draws the combined precision and recall intervals each span zero to one. The exercise verifies calculations and illustrates the cost of insufficient data.
