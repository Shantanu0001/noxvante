# NOXVANTE supply-chain review

**4.1.0rc2 · 29 December 2026 · Linux research candidate**

## Decision and boundary

For a controlled lab retest with approved data and ordinary user permissions. Hold production use and public promotion. No audit can establish that a project contains zero vulnerabilities. A correct hash gives a byte comparison with the expected artifact. It cannot tell whether the original source was trustworthy or whether a particular VM is patched.

The new build names its inputs, checks a lock digest, verifies vendored content before assembly, parses version metadata as text and verifies the packaged sources against the outer tree. It can rebuild offline. No package installer or updater runs as part of analysis.

## Source and distribution

A Git checkout has an explicit source list and a locally built executable. Use `sh ci/verify.sh --source` after reviewing the source and repository identity. The source check does not verify a signature. No signing step runs in pull-request CI. See [GitHub publication](GITHUB.md).

## Verify the signed lab ZIP before executing

1. Get the SHA-256 of the archive from a trusted channel. Compare it with the downloaded file using a system tool. Stop on any mismatch. Verify before extracting, installing or executing candidate code.
2. Extract to a new, private local directory. Do not merge with a previous installation. Run the following from the extracted root using trusted system utilities. Inspect the output before continuing.

```sh
sha256sum release.pub
/usr/bin/openssl pkeyutl -verify -pubin -inkey release.pub -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
sha256sum -c --quiet SHA256SUMS
/usr/bin/python3 -I -S ci/preflight.py
/usr/bin/python3 -I -S dist/noxvante.pyz --version
```

The Ed25519 key was generated for this candidate only. The signing key was created in memory and is not retained. The manifest covers the public key and payload except for the manifest and signature themselves. The outer ZIP is pinned by the separately supplied archive digest. A substituted archive could contain a different key and matching signature. This signature protects the manifest once the key is trusted. It is not an organization identity or a hosted build attestation. Do not use this key for the next release. Arrange maintainer-controlled signing, protected build identity and a separate trust channel before publication.

The preflight expects a clean tree, checks file identity, selected secret signatures, nested source equality and links. Running a checker from a previously untrusted archive is unsafe. Archive comparison comes first. For a separate developer check use `sh ci/verify.sh` from a disposable copy. This uses source code from that copy and a locally selected Python. Use a trusted PATH, interpreter and test host. The build compares bytes in memory and refuses a different existing executable.

## Interruption handling

A cancellation test during development caught a private temporary directory left behind if SIGTERM arrived while a resource was being created. The single-threaded batch worker now defers SIGINT and SIGTERM briefly until cleanup is registered for the private scratch directory and staging file. A regression test sends SIGTERM during both acquisitions and checks the directory and prior signal mask afterward. Forced termination, power loss, filesystem errors and VM snapshots still require separate retention controls.

## Component decisions

| Component | Evidence obtained | What remains |
| --- | --- | --- |
| idna 3.22 | The upstream PyPI wheel SHA-256 matches the recorded pin. All local vendor files match the inherited lock | Independently repeat the wheel and publisher provenance checks before tagging |
| Vulnerability databases | The advisory for CVE-2026-45409 applies to releases before 3.15. This candidate carries 3.22 | A single advisory check is insufficient. Run a full current vulnerability scan for all components before promotion |
| Public Suffix List | December 23, 2026 snapshot at fb7b2f6c14cfb03225337305b59adbc9a0fadc1e. The distributed bytes match the inherited lock. Test results compare site grouping against libpsl | Verify the upstream snapshot independently and review grouping changes before updating |
| Host software | Python, SQLite, OpenSSL, TShark, Dumpcap, system libraries, kernel and optional Suricata are external. The SBOM covers the zipapp dependencies. The outer manifest includes both adapters | Check the actual host's installed versions, package integrity, updates and distribution security notices. No assessment of the operator's installed software is implied |
| Local hygiene checks | Preflight checks source and nested Python archive content against selected patterns. The build checks the dependency lock. Source CI verifies file membership and test outputs | These checks are limited. Repeat independent secret, static analysis and dependency scans before publication |
### Reproduce input comparisons

See ci/inputs.lock.json for upstream and distributed hashes. Given retained, verified copies of the **exact** upstream files, run `python3 -I -S ci/check_inputs.py /path/to/idna-3.22-py3-none-any.whl /path/to/public_suffix_list.dat`. The list at the live upstream URL will change. A later snapshot should fail this comparison. The checker reads local files and performs no installation or download. A new dependency approval must update the lock and its digest in build.py, affected policies, the executable, both adapter pins, inventory, examples, evidence, manifest and release signature. Train or re-evaluate any model against the new normalization settings.

### Runtime review

Inspect calls to external binaries, including packet decoders, and test parser limits independently on the deployment host. Passing argument lists to a child process does not protect against defects in the decoder. Avoid privileged operation and keep sensitive data out of logs.

## Deployment checks on Kali

Inventory the actual guest before a live trial. These commands read local system information. A local package cache may be stale. Compare against approved, current distribution advisories and the upstream security notices. Do not publish raw machine inventory.

```sh
/usr/bin/python3 -I -S -c 'import sys,sqlite3,ssl; print(sys.version.split()[0],sqlite3.sqlite_version,ssl.OPENSSL_VERSION)'
/usr/bin/openssl version
/usr/bin/tshark --version | head -n 1
/usr/bin/dumpcap --version | head -n 1
/usr/bin/dpkg-query -W python3 libsqlite3-0 openssl tshark wireshark-common
/usr/bin/dpkg --verify python3 libsqlite3-0 openssl tshark wireshark-common
```

Package verification only checks metadata the package manager has. It cannot establish absence of vulnerabilities. Never grant the Python application elevated privileges. Keep packet capture access restricted to approved accounts. Start with self-tests and small trusted captures. Handle third-party captures in an isolated, disposable VM with resource limits. Keep host shared folders and clipboard exposure to the minimum needed. Live capture of all guest-visible UDP/53 replies requires explicit scope approval.

## Controls and gaps

| Control family | Present | Still required for a public or operational release |
| --- | --- | --- |
| Source integrity | Separate release tree, fixed inputs and testable build | Reviewed version control history, protected branches, mandatory review and restricted release identity |
| Build integrity | Offline build, vendor lock, artifact comparison, source inventory and tests | Isolated trusted builder, maintained actions pinned to reviewed commits, authenticated provenance and release policy enforcement |
| Delivery | Archive digest, one-time signed manifest and clean-tree checks | Maintainer-controlled verification identity, documented rotation, revocation and rollback |
| Vulnerability management | Dependency queries, secret and code checks, limited runtime scope | Recurring advisory review, coordinated reporting, response owner and patch process |
| Operational risk | Local processing, no automatic blocking, explicit capture selection, redaction | Target-host review, independent incident labels, sustained load and failure drills, control of temp files and output access |

The review uses [NIST SSDF](https://csrc.nist.gov/Projects/ssdf/publications) and the [SLSA 1.2 build track](https://slsa.dev/spec/v1.2/build-track-basics) as guidance. No certification or SLSA level is claimed. Related references include [pip secure installs](https://pip.pypa.io/en/stable/topics/secure-installs/), [PyPI idna](https://pypi.org/project/idna/3.22/), [OSV query semantics](https://google.github.io/osv.dev/post-v1-query/), [idna advisory](https://github.com/advisories/GHSA-65pc-fj4g-8rjx), [Public Suffix List](https://publicsuffix.org/list/) and [Wireshark advisories](https://www.wireshark.org/security/).
