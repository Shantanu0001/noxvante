# NOXVANTE

**Find bursts of failed DNS lookups and exact watchlist matches in local DNS logs.**

NOXVANTE is a Linux command-line tool for analysts investigating possible domain generation algorithm (DGA) activity. It groups queries by client IP and time, then reports which windows deserve review and why. The default report hides client addresses and sample hostnames.

[Download 1.0.1](https://github.com/Shantanu0001/noxvante/releases/tag/v1.0.1) · [Verify downloads](docs/SUPPLY_CHAIN.md) · [Run on your data](docs/OPERATIONS.md) · [Detection method](docs/METHODS.md) · [Security](SECURITY.md)

## Start with the examples

Use an ordinary Linux account with Python 3.11 or later and SQLite. The core bundles its Python dependency and suffix list. The examples run offline without packet capture or a package installer.

1. Download the seven files attached by the maintainer to the [release](https://github.com/Shantanu0001/noxvante/releases/tag/v1.0.1). Choose `NOXVANTE-1.0.1-source.zip` for the source. GitHub also generates two archives with different packaging.
2. Follow the [signature and checksum instructions](docs/SUPPLY_CHAIN.md). Confirm the signing key independently before trusting the files. Extract the verified ZIP in a clean directory, rebuild and compare the executable as described there.
3. Run the examples below from the extracted `NOXVANTE-1.0.1` directory. The standalone `noxvante.pyz` contains the core commands. The source directory supplies the examples, profiles and packet adapters.

**From a trusted source checkout** run `sh ci/verify.sh --source` first. This builds `dist/noxvante.pyz` and runs the local checks. Full verification also needs OpenSSL, Unicode-enabled libpsl and executable temporary storage. Source mode reports `signature_verified: false` because the SSH signature is checked separately.

### Check the default policy

```sh
python3 -I -S dist/noxvante.pyz --version
python3 -I -S dist/noxvante.pyz detect examples/dns.jsonl --summary-only
```

The published build reports `1.0.1`. The current source build reports `1.0.2-dev`. Expect **26 accepted events, eight client windows and zero reviews**. No client reached the default threshold in this sample.

### See a review

Lower the site threshold to three for this example and enable its synthetic watchlist.

```sh
python3 -I -S dist/noxvante.pyz detect examples/dns.jsonl \
  --min-sites 3 --watch examples/watch.tsv
```

Expect **three reviews** followed by a summary. Two windows meet the burst rule. One matches the watchlist. These selected fields come from the first result.

```json
{
  "kind": "window",
  "answered": 4,
  "nxdomain": 3,
  "distinct_nx_sites": 3,
  "nx_fraction": 0.75,
  "review": true,
  "reasons": ["distinct_nxdomain_burst"]
}
```

Three of four replies said the requested name did not exist. The failures covered three sites. This clears the example threshold. Four failures under the same site would count as one failed site.

## How a review is triggered

| Reason | Condition |
| --- | --- |
| `distinct_nxdomain_burst` | In one five-minute window, a client gets NXDOMAIN replies for **at least 10 distinct eligible sites** and NXDOMAIN accounts for **at least 50% of its answered queries**. Both defaults are inclusive. |
| `watchlist_exact` | A canonical hostname matches an approved local entry valid for the entire window. This can trigger independently of the response code. The list is off by default. |

Missing replies stay outside the fraction. A site is one label above the matching public or private suffix. Unknown suffixes can contribute to the fraction but do not increase the eligible site count. Both reasons can occur in one window.

A burst can also come from broken software or a shared resolver. Check the client, process and outbound connections before escalating. NOXVANTE does not attribute malware families, prove compromise or block traffic. A quiet result cannot establish that a host is clean.

## Choose an input

| Available data | Start here |
| --- | --- |
| Zeek DNS JSON lines | `detect` with [the Zeek profile](deploy/pilot.toml) |
| Suricata EVE v3 DNS replies | `detect` with [the EVE profile](deploy/eve.toml) |
| Bare hostnames | `analyze` for descriptive domain statistics |
| Approved indicators | [STIX and internal MISP conversion](docs/CONTROLS.md). The development build excludes MISP rows from Suricata rule export |
| A closed PCAP or PCAPNG | `noxvante_pcap.py` for aggregate review of eligible UDP and TCP replies |
| An authorized Linux sensor | `noxvante_live.py` for a foreground UDP pilot with aggregate output |

**MISP handling.** The published 1.0.1 converter can discard distribution restrictions. Keep restricted feeds out of that converter. The unreleased source build requires a separately approved internal audience and rejects sharing groups.

**For ongoing monitoring**, start with closed, time-aligned files from an existing sensor. Splitting one client window across files can hide a burst. The packet adapters use the default behavior rule only. Check [decoder security](SECURITY.md) before using either adapter.

The [operator guide](docs/OPERATIONS.md) covers both sensor profiles, private output, investigation, scheduled processing and live trials. Keep logs and reports outside this repository.

## Release 1.0.1

This maintenance release improves timestamp precision, indicator validation, model provenance and managed audit checks. See the [changelog](CHANGELOG.md) and [1.0.1 validation results](https://github.com/Shantanu0001/noxvante/blob/v1.0.1/docs/RELEASE.md).

The release includes 104 core and integration tests and 23 simulated adapter tests. The bundled labels are synthetic. Detection accuracy on independently labeled network traffic remains unmeasured. The optional research model requires local training and leaves the review decision unchanged.

- [Privacy, indicator handling and model evaluation](docs/CONTROLS.md)
- [Design history and comparisons](docs/COMPARISON.md)
- [Contributing](CONTRIBUTING.md) and [reporting a security issue privately](SECURITY.md)

## License

First-party code, documentation and synthetic examples use [Apache 2.0](LICENSE). See [NOTICE](NOTICE), the [idna license](idna/LICENSE.md) and the [Public Suffix List license](licenses/public_suffix.md) for third-party terms.
