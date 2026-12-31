# Publishing NOXVANTE

The source tree reports 1.0.2-dev. The publication details below describe the existing 1.0.1 release. Never reuse its tag, assets or digests for a development build.

## Release preparation

Use the reviewed source tree on the default branch. Run `sh ci/verify.sh --source` in a clean checkout. Inspect changes, check third-party notices and review commit identities, workflows, logs and artifacts before publishing the release.

The release title is **NOXVANTE 1.0.1**. Use a signed annotated tag named `v1.0.1`. Record the SHA-256 digest of the checksum manifest in the tag message and verify the target commit before pushing that tag. Select the existing tag in GitHub Releases. Keep the draft private until the downloaded assets match the signed manifest. Use a regular release for this version. The release number does not establish suitability for operational deployment.

## Public research repository

- Confirm who owns and maintains the first-party code and can distribute it under Apache-2.0. Keep third-party notices and full covered source. Check name availability in your selected namespace and any branding risks before announcement.
- Establish a private reporting route and verify receipt. Enable [private vulnerability reporting](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/configure-vulnerability-reporting/configure-for-a-repository) when public. Check [secret scanning and push protection](https://docs.github.com/en/code-security/how-tos/secure-your-secrets/prevent-future-leaks/enable-push-protection) where available. Review the public-facing project description and support policy.
- Describe the project as a defensive DNS analysis tool for research and controlled evaluation. Document which sensor versions you actually tested. Do not claim field accuracy, host coverage or production suitability from synthetic tests.

## Release assets and deployment

Build the reviewed source in a controlled environment. Retest the real adapters on Kali, review target OS advisories and validate the SBOM and provenance. Publish the artifact hash and a maintainer-controlled signature or [build attestation](https://docs.github.com/en/actions/concepts/security/artifact-attestations). Test verification as a recipient. Use a dedicated maintainer signing key. Keep signing separate from pull-request CI.

Production use needs separate validation with representative labeled traffic, recovery tests, privacy review, integration checks and an operational owner. See [release gates](RELEASE.md).

## Review GitHub Actions updates

[Dependabot](../.github/dependabot.yml) checks GitHub Actions for version updates every Monday. After merging this configuration, check **Insights → Dependency graph → Dependabot** for a successful GitHub Actions update job. A successful check can find no updates. Review upstream security advisories separately, since [GitHub limits alerts for SHA references](https://docs.github.com/en/code-security/reference/supply-chain-security/dependency-graph-supported-package-ecosystems).

Follow these steps when updating `actions/checkout` in the [verification workflow](../.github/workflows/verify.yml).

1. Confirm the full commit SHA belongs to the upstream action repository and matches the intended release tag. Review the changes, release notes, runner requirements and permissions. Check that the version comment matches the tag.
2. Keep full SHA enforcement enabled. Under **Settings → Actions → General**, add only the reviewed `actions/checkout@<new SHA>` entry alongside the current one. A new pin can be blocked until it is allowed. Avoid wildcards.
3. Run the required `verify` check on the reviewed revision. Preserve read-only permissions and `persist-credentials: false`. Merge through a pull request and confirm verification on `main`.
4. Remove the old entry once active workflows no longer need it. If the change is abandoned, remove the proposed entry. For a rollback, approve the previous pin before submitting a revert.

The schedule covers Actions only. Follow the [vendored dependency procedure](SUPPLY_CHAIN.md) for Python updates.
