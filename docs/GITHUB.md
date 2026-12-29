# First GitHub publication

Suggested repository name — **noxvante**
Suggested description — **Local DNS analysis for investigating possible DGA activity. Supports Zeek, Suricata and authorized packet captures.**

## Private staging

1. Start from the source ZIP. Keep the separate signed laboratory ZIP, downloads, captures and previous directories outside the repository. Use a new empty private repository. Review the account name and commit email that will appear publicly.
2. Confirm that your empty GitHub repository is private and uses **SHA-256** before following the example below. [GitHub's hash algorithm guidance](https://docs.github.com/en/repositories/creating-and-managing-repositories/about-repositories#about-sha-256-repositories) explains the required object format. A Git object ID and an archive checksum serve separate purposes. The local and remote Git repositories must use the same object format. Git 2.30 or later supports SHA-256 repositories. Cloning an empty SHA-256 remote requires Git 2.41 or later. For an existing checkout, skip initialization and inspect the format with `git rev-parse --show-object-format`. Do not reinitialize an existing repository to change its format.
3. Inspect the contents and workflow. Confirm the archive digest through a trusted channel before running code. With a trusted Linux toolchain, run these commands in a fresh source directory. Stop on failure.

```sh
set -eu
umask 077
git init -b main --object-format=sha256
test "$(git rev-parse --show-object-format)" = sha256
sh ci/verify.sh --source
git add --pathspec-from-file=ci/source-files.txt
git ls-files | LC_ALL=C sort | diff -u ci/source-files.txt -
git diff --cached --check
git diff --cached --stat
git status --short
```

4. Review the staged contents and license obligations. Check the new repository for secrets and vulnerable dependencies with your maintained scanners, including vendored code. Review any existing history separately if reusing a repository. The source allowlist checks paths, not ownership or safe content.
5. Only after review, make the initial commit and push it to your chosen private remote. Verify the **Verify NOXVANTE** workflow on GitHub. Review the checkout action commit before enabling jobs. Limit workflow permissions, protect the default branch and restrict tag creation to authorized maintainers.

The expected index contains 84 source paths. The generated zipapp must stay untracked. Confirm your commit identity and the remote owner, privacy and empty state before the first push. If the remote already contains commits, work from a clean clone and review differences. Do not force-push over existing history. The pinned checkout action includes [SHA-256 repository support](https://github.com/actions/checkout/pull/2439). Verify the hosted workflow separately.

## Public research repository

- Confirm who owns and maintains the first-party code and can distribute it under Apache-2.0. Keep third-party notices and full covered source. Check name availability in your selected namespace and any branding risks before announcement.
- Establish a private reporting route and verify receipt. Enable [private vulnerability reporting](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/configure-vulnerability-reporting/configure-for-a-repository) when public. Check [secret scanning and push protection](https://docs.github.com/en/code-security/how-tos/secure-your-secrets/prevent-future-leaks/enable-push-protection) where available. Review the public-facing project description and support policy.
- Describe the project as a research candidate. Document which sensor versions you actually tested. Do not claim field accuracy, host coverage or production suitability from synthetic tests.

## Release assets and deployment

Build the tagged source in a controlled environment. Retest the real adapters on Kali, review target OS advisories and validate the SBOM and provenance. Publish the artifact hash and a maintainer-controlled signature or [build attestation](https://docs.github.com/en/actions/concepts/security/artifact-attestations). Test verification as a recipient. Do not reuse the laboratory key as a maintainer identity. Keep signing separate from pull-request CI.

Production use needs separate validation with representative labeled traffic, recovery tests, privacy review, integration checks and an operational owner. See [release gates](RELEASE.md).
