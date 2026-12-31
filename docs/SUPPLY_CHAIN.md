# NOXVANTE supply-chain review

**Published distribution 1.0.1 · Linux**

The checkout builds 1.0.2-dev with its own SBOM and executable pins. The following download verification procedure applies to the published assets only. Keep the two builds in separate clean directories.

## Decision and boundary

Use approved data and ordinary user permissions. Operational use requires a separate evaluation. No audit can establish that a project contains zero vulnerabilities. A correct hash gives a byte comparison with the expected artifact. It cannot tell whether the original source was trustworthy or whether a particular VM is patched.

The new build names its inputs, checks a lock digest, verifies vendored content before assembly, parses version metadata as text and verifies the packaged sources against the outer tree. It can rebuild offline. No package installer or updater runs as part of analysis.

## Source and distribution

A Git checkout has an explicit source list and a locally built executable. Use `sh ci/verify.sh --source` after reviewing the source and repository identity. The source check does not verify a signature. No signing step runs in pull-request CI. See [GitHub publication](GITHUB.md).

## Verify the signed distribution on Linux

Use a clean directory. Obtain the maintainer's Ed25519 public key through an authenticated channel and save it as `trusted.pub`. Compare its fingerprint independently with the published signing identity. The copy of `noxvante.pub` on the download page alone cannot authenticate the release. Keep only the one intended public key in `trusted.pub`.

```sh
(
set -eu
umask 077
trust=$(mktemp)
trap 'rm -f -- "$trust"' EXIT
printf 'noxvante-maintainer namespaces="noxvante-release" %s\n' "$(cat trusted.pub)" > "$trust"
ssh-keygen -Y verify -f "$trust" -I noxvante-maintainer -n noxvante-release -s SHA256SUMS.sig < SHA256SUMS
sha256sum --strict -c SHA256SUMS
)
```

Verify five payloads including `NOXVANTE-1.0.1-source.zip`. GitHub's automatically generated source archives have different packaging. Only after successful verification, extract the named ZIP into an empty directory and run `sh ci/verify.sh --source` in the extracted root. Compare the rebuilt executable with the separate download using `cmp dist/noxvante.pyz ../noxvante.pyz`. A clean source rebuild does not authenticate a publisher. The source checker reports `signature_verified: false` because SSH verification is external.

## Interruption handling

A cancellation test during development caught a private temporary directory left behind if SIGTERM arrived while a resource was being created. The single-threaded batch worker now defers SIGINT and SIGTERM briefly until cleanup is registered for the private scratch directory and staging file. A regression test sends SIGTERM during both acquisitions and checks the directory and prior signal mask afterward. Forced termination, power loss, filesystem errors and VM snapshots still require separate retention controls.

## Component decisions

| Component | Evidence obtained | What remains |
| --- | --- | --- |
| idna 3.22 | The upstream PyPI wheel SHA-256 matches the recorded pin. All local vendor files match the inherited lock | Independently repeat the wheel and publisher provenance checks before tagging |
| Vulnerability databases | The advisory for CVE-2026-45409 applies to releases before 3.15. This release carries 3.22 | A single advisory check is insufficient. Run a full current vulnerability scan for all components before promotion |
| Public Suffix List | December 23, 2026 snapshot at fb7b2f6c14cfb03225337305b59adbc9a0fadc1e. The distributed bytes match the inherited lock. Test results compare site grouping against libpsl | Verify the upstream snapshot independently and review grouping changes before updating |
| Host software | Python, SQLite, OpenSSL, TShark, Dumpcap, system libraries, kernel and optional Suricata are external. The SBOM covers the zipapp dependencies. The source archive includes both adapters | Check the actual host's installed versions, package integrity, updates and distribution security notices. No assessment of the operator's installed software is implied |
| Local hygiene checks | Preflight checks source and nested Python archive content against selected patterns. The build checks the dependency lock. Source CI verifies file membership and test outputs | These checks are limited. Repeat independent secret, static analysis and dependency scans before publication |

### Monitor the bundled Python dependency

The offline build includes the reviewed copy of `idna`. [ci/requirements.txt](../ci/requirements.txt) exposes its exact version to GitHub's dependency graph. No pip installation is needed. Existing local scanners can continue to read [ci/inventory.txt](../ci/inventory.txt).

After a reviewed dependency update, build the zipapp in a fresh checkout and run `python3 -I -S ci/inventory.py`. This regenerates both pins and the [CycloneDX SBOM](../dist/sbom.cdx.json). Run `python3 -I -S ci/inventory.py --check` to compare all three files with the build without rewriting them. The verification suite runs this check.

A pull request that changes only the manifest leaves the bundled code unchanged. Review the upstream advisory and follow the input verification steps below before updating the vendored files. After merging, confirm that **Insights → Dependency graph** lists the expected PyPI package and version under `ci/requirements.txt`. Review suffix data and host packages separately.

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
| Delivery | Archive digest, detached SSH signature procedure and source checks | Maintainer-controlled verification identity, documented rotation, revocation and rollback |
| Vulnerability management | Dependency queries, secret and code checks, limited runtime scope | Recurring advisory review, coordinated reporting, response owner and patch process |
| Operational risk | Local processing, no automatic blocking, explicit capture selection, redaction | Target-host review, independent incident labels, sustained load and failure drills, control of temp files and output access |

The review uses [NIST SSDF](https://csrc.nist.gov/Projects/ssdf/publications) and the [SLSA 1.2 build track](https://slsa.dev/spec/v1.2/build-track-basics) as guidance. No certification or SLSA level is claimed. Related references include [pip secure installs](https://pip.pypa.io/en/stable/topics/secure-installs/), [PyPI idna](https://pypi.org/project/idna/3.22/), [OSV query semantics](https://google.github.io/osv.dev/post-v1-query/), [idna advisory](https://github.com/advisories/GHSA-65pc-fj4g-8rjx), [Public Suffix List](https://publicsuffix.org/list/) and [Wireshark advisories](https://www.wireshark.org/security/).
