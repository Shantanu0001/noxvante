# Changes

## 4.1.0rc2 · 29 December 2026

The project now uses **NOXVANTE**. This research candidate retains the preceding candidate’s behavioral thresholds and schema versions. Integration names have changed.

| Surface | Current value |
| --- | --- |
| Repository and executable | `noxvante` and `dist/noxvante.pyz` |
| Saved and live adapters | `noxvante_pcap.py` and `noxvante_live.py` |
| STIX and MISP local fields | `x_noxvante_sid` and `x_noxvante_rev` |
| ECS object and dataset | `noxvante` and `noxvante.dns` |
| Splunk sourcetype | `noxvante:dns` |
| Metric prefix | `noxvante_batch_` |
| Optional history | `~/.noxvante-rc-live/windows.jsonl` |
| Service template and account | `deploy/noxvante@.service` and `noxvante` |

Deploy the matching adapters and executable together. Keep any prior installation intact until you have checked mappings, service paths, history retention and representative outputs. The new retention helper targets the new prefix only. Old data will need separate handling. No accounts, services or credentials are created by installation.

The source and signed bundle have separate verification paths. The source repository omits the executable and signing materials. Its offline build recreates the executable covered by the inventory. The packet tests verify the entire synthetic capture digest. The [release record](docs/RELEASE.md) distinguishes local test results from deployment work.
