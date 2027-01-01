# Suricata 8.0.9 offline replay

A maintainer ran two synthetic PCAP replays on Kali Linux amd64 against NOXVANTE 1.0.2-dev at commit `b66de420bafc5a0c42e6498825c3e3696d274710748fdcad7a372d02ece6bd01`. This record summarises that run with the standalone validation helper. The [repository replay](../ci/suricata_replay.py) reproduces the checks. The service was masked and inactive before and after the run.

## Results

Suricata accepted the generated DNS rule (SID 9200011, revision 1). NOXVANTE rejected a duplicate SID and an expired indicator during rule generation. The rule generator checks the current time. A deployed rule still requires a removal schedule.

| Input | DNS requests | DNS replies | Alerts | Total EVE records |
| --- | ---: | ---: | ---: | ---: |
| Queries only | 4 | 0 | 2 | 6 |
| Queries with replies | 4 | 4 | 2 | 10 |

Both replays matched `watch.example.net` and its mixed-case spelling. Neither `sub.watch.example.net` nor `watch.example.com` produced an alert.

NOXVANTE processed the paired EVE v3 file twice. Each run accepted four replies, excluded four requests and two non-DNS alerts, and rejected zero rows. Two replies were NOERROR and two were NXDOMAIN.

- With the example watchlist, the two case variants resolved to one exact host in a single five-minute window. The window required one review for `watchlist_exact`.
- With [the managed EVE profile](../deploy/eve.toml), the watchlist was disabled. The same window required zero reviews. Audit schema 2 counts and input and build digests agreed with the run.

## Reproduction

Follow the [offline replay instructions](../docs/OPERATIONS.md). The test uses documentation addresses and example names. No raw packets, EVE logs or local service configuration are stored here.

| Component | SHA-256 |
| --- | --- |
| Kali Suricata 1:8.0.9-2 executable | `61b8c780a182eff2d352c48e77910c0d277b65c29a7cb4bf8c913db314e4e3bb` |
| NOXVANTE executable | `f2816012e36dc62b226f44c893457533cc49633bdc0a60b295d1fcc186dd0cc6` |
| CycloneDX SBOM | `5b7848ead8866397c8947cbc200991da8956b54a171a2a8a236cdeb8056f616a` |
| Generated rule file | `8af304fb1d5295dce48fa30a54482cb97233a3c3451e1514f259e810c1dac7f1` |
| Standalone validation helper | `48f7202fb6e6b6004be32c2b38b062f448913f1fbb487ae054ce045d69d97436` |

This small test covers rule matching, reply ingestion and audit accounting. Live collection, sustained throughput, packet loss and detection accuracy on independently labelled traffic remain unmeasured.
