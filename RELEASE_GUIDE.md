# Windows release procedure

A push to master builds an **unsigned test candidate**. For stable releases, only an Authenticode-signed build that passes both desktop jobs can enter the release draft workflow. The Windows Server CI job is useful for packaging and regression tests. It does not certify either desktop OS.

## GitHub-attested preview

Use a Python version such as `2.1.1rc1` and the corresponding tag `v2.1.1-rc.1`. Dispatch preview.yml on master with the successful push CI run ID. It verifies the build and creates a draft with a detached Sigstore bundle. Check the six asset hashes and publish with prerelease=true and make_latest=false. Dispatch verify-preview.yml on that tag with the SHA-256 of checksums.txt. Both runners must verify provenance before execution. GitHub attestations leave the Windows publisher unverified. Windows 10 still requires a client test for stable release.

## One-time provisioning

Use an existing [Microsoft Artifact Signing](https://github.com/Azure/artifact-signing-action) account with completed identity validation and a **Public Trust** certificate profile. Create a federated identity for the GitHub environment `windows-signing` with subject `repo:superFRANK666/CodeSentinel:environment:windows-signing`. Restrict the environment to protected master and trusted reviewers. Grant the identity the certificate profile signer role only on the intended profile. The workflow uses OIDC. No private keys, PFX files or client secrets belong in Git or chat.

| GitHub Actions variable | Scope | Value |
| --- | --- | --- |
| `WINDOWS_PUBLISHER` | Repository | Exact expected signing certificate Subject, including organization and country, from a separately verified certificate. |
| `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID` | windows-signing | Federated application, tenant and subscription identifiers. |
| `SIGNING_ENDPOINT` | windows-signing | HTTPS regional account endpoint under codesigning.azure.net. |
| `SIGNING_ACCOUNT`, `SIGNING_PROFILE` | windows-signing | Account and validated public certificate profile names. |

Use dedicated disposable Windows x64 client VMs with default trusted roots, PowerShell 7, Python 3.12 support and clean user profiles. Configure a protected `windows-lab` environment for master and reviewed release tags. Restrict the runner group to approved workflows and trusted refs. Do not expose persistent self-hosted runners to public pull requests. Run as a standard user. These tests install and uninstall the product.

| Required runner labels | Actual OS check |
| --- | --- |
| self-hosted, Windows, X64, codesentinel-win10 | Windows client, build 19045 through 21999 |
| self-hosted, Windows, X64, codesentinel-win11 | Windows client, build 22000 or later |

## Release a commit

1. Update the product version, release notes and installation documentation. Keep the wrapper protocol, SARIF and ruleset versions independent.
2. Run **CI** by pushing to master. Save its run ID. It builds the executable, packages and tests the unsigned candidate and validates that unsigned files fail signature checks.
3. Run **Sign and test Windows release** on master with that CI run ID. It checks the originating workflow, SHA and EXE hash. It signs the CLI, verifies it before packaging, signs Setup, checks publisher and timestamp, then calculates the final hashes. Both desktop runners test the same artifact, verify signatures and file hashes, exercise the portable and installed variants and uninstall. Require both jobs to pass. Never label a server-only run as desktop validation.
4. Run **Stage tested Windows release** with the signed workflow run ID. Check all five asset hashes, release notes and SHA. Keep incomplete drafts unpublished. Publish the reviewed draft as the latest stable release.
5. Run **Verify published Windows release** on the exact tag with the SHA-256 of checksums.txt from staging. The two client runners download all assets from the public release, check trust before execution and repeat the installation suite. Confirm all jobs and annotations before announcing the release.

Verify manually on a clean Windows desktop after an ordinary browser download. Check Properties → Digital Signatures and the publisher shown at launch for both executables. Record OS build and any SmartScreen prompt. Do not disable Windows protections. [SmartScreen reputation](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/smartscreen-reputation) can still trigger a prompt for newly signed files.

```powershell
Get-AuthenticodeSignature .\CodeSentinel.exe, .\CodeSentinel-Setup-x64-v2.1.1.exe |
  Select-Object Path, Status, @{Name='Publisher';Expression={$_.SignerCertificate.Subject}}, TimeStamperCertificate
```

For local unsigned builds use the dependency commands in [.github/workflows/ci.yml](.github/workflows/ci.yml) in a clean Windows checkout. Run `python scripts/create_release.py`, `python scripts/check_windows_contract.py` and `python scripts/verify_windows.py`. The tests use an unattended installation. Build outputs are in `dist/assets`.
