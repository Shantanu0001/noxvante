# Contributing to NOXVANTE

Work in a disposable Linux checkout. Keep packet captures, customer data, local policies, indicators, keys and reports outside the tree. Use documentation addresses and synthetic examples. Follow [SECURITY.md](SECURITY.md) for sensitive findings.

## Local checks

Run `sh ci/verify.sh --source` from the root of a clean checkout. This builds the Python archive offline, checks the source inventory and packaged files, runs the tests and compares the examples. The development workflow permits a top-level Git directory. It does not authenticate a release. Use the signed verification path for a distribution archive.

When adding a file, explicitly review its path and contents before adding the path to the sorted [source inventory](ci/source-files.txt). Review `.gitignore` for data exclusions. Avoid force-adding files. Use `git diff --cached --stat` and inspect the actual staged diff before each commit.

The builder preserves an existing executable on mismatch. For core changes use a fresh checkout without a prior build. Review the new executable size and digest, update both adapters and the partition runner and rebuild the inventory with `python3 -I -S ci/inventory.py`. Refresh affected regression outputs, load and repeated-job evidence, then run the full checks. Document why results changed. Dependency updates require the additional steps in the [supply-chain notes](docs/SUPPLY_CHAIN.md).

## Pull requests

Describe the problem and the failure case. Include a regression test, describe any effect on data disclosure and document migrations for changed fields. Keep capture and external services out of automated checks. The workflow runs untrusted pull-request code on a hosted runner with read-only repository access. Do not grant this job secrets, write permissions or deployment privileges.

Submit only work that you are authorized to contribute under the terms in [LICENSE](LICENSE) and [NOTICE](NOTICE).
