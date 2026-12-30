# Publishing NOXVANTE 1.0.1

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
