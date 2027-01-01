# Offline DNS sensor comparison

On 1 January 2027 a maintainer ran the Phase 2.11b helper against NOXVANTE 1.0.2-dev at commit `b829e7d14029f932e62a25cb65e352032db8b11c76f7e8c40a0c33f4d25e5a4d`. The lab used Kali amd64, Python 3.14.11, Docker 28.5.2, Zeek 9.0.2, Suricata 8.0.9 and TShark 4.6.10. The fixed [captures](../ci/suricata_replay.py) use example names and documentation addresses. No live interface was used.

## Observed results

All three paths agreed on four paired replies by transaction ID, client, lowercased question and response code. Each yielded two NOERROR and two NXDOMAIN replies, three distinct names and the same redacted five-minute window. Two spellings of the watched name counted as one exact host. The window required one review for `watchlist_exact`. None of the three inputs had a rejected record.

| Input | Accepted | Excluded | Missing replies | NXDOMAIN fraction |
| --- | ---: | --- | ---: | ---: |
| Zeek paired transactions | 4 | None | 0 | 0.5 |
| Suricata EVE v3 | 4 | 4 requests and 2 alerts | 0 | 0.5 |
| TShark replies via the packet adapter | 4 | None after frame selection | 0 | 0.5 |
| Zeek queries only | 4 | None | 4 | Undefined |

With the example watchlist disabled, the managed Zeek and EVE profiles each reported zero reviews on the paired capture. Both schema 2 audit records reconciled with their inputs. Suricata produced two exact alerts for SID 9200011 and none for the two negative controls.

The separate Zeek query-only replay still produced one watchlist review in diagnostic mode. The managed policy refused publication because all four responses were missing. The reply-only paths cannot establish the number of unanswered transactions.

## Reproduction and limits

The [repository runner](../ci/sensor_replay.py) implements the same checks. See [operator instructions](../docs/OPERATIONS.md). The standard test suite exercises simulated records and the rebuilt executable without the three engines.

| Reviewed input | SHA-256 |
| --- | --- |
| Standalone Phase 2.11b helper | `3af481830c3f4d2aa82c2ff7f7a1ea958d3ea2414072d025fdcb4cbe76b0c344` |
| Paired PCAP, 808 bytes | `7ee35d09ad751c4887ee7a85635976ab06c9003983fe6745dcaaa7ae5d44efdd` |
| Query-only PCAP, 400 bytes | `7622aa00a0157c92d49727dd93978527e227b76ff50da72ddc79d999d8d29deb` |
| Zeek Linux AMD64 image manifest | `72ce114e08861889004732ca3f65744eb9b5b6ac69940e9633c58a496eb0f320` |
| Zeek image configuration | `10906000a51fade29192fbf3be0d49458e77b375c6b997c945b921f4162d5115` |
| NOXVANTE executable | `f2816012e36dc62b226f44c893457533cc49633bdc0a60b295d1fcc186dd0cc6` |
| CycloneDX SBOM | `5b7848ead8866397c8947cbc200991da8956b54a171a2a8a236cdeb8056f616a` |

The digest identifies the selected image. The maintainer did not independently verify a publisher signature. The test compares one synthetic IPv4 UDP scenario. Query and reply timestamps fall in the same window. Agreement here does not establish behavior across window boundaries, field accuracy, throughput or capture loss.
