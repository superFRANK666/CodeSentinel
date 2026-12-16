# Publishing CodeSentinel for Windows

1. Update the product version in pyproject.toml, the CLI, reports, wrapper, installer documentation and release notes. Keep protocol and ruleset versions independent. Use a fresh checkout and run CI on master.
2. The Windows job uses Python 3.12, PyInstaller and Inno Setup 6. It builds the core EXE once, packages the same bytes in the ZIP and per-user installer, verifies checksums and runs installed application tests before uploading `windows-release`. The artifact expires after 14 days.
3. Run **Stage tested Windows release** on master with the successful CI run ID. It checks the commit, branch, workflow, artifact digest and file hashes, then creates a draft. Inspect the draft, all five asset digests and the target commit. A failed upload can leave an incomplete draft. Keep it unpublished until all files match.
4. Publish the reviewed draft as the latest stable release. Verify the tag points at the tested SHA. Run **Verify published Windows release** on that tag, entering the SHA-256 of `checksums.txt` printed by the staging job. This downloads all public assets on a separate Windows machine and repeats package checks, install, functional tests and uninstall.
5. Confirm all jobs succeeded without warning annotations. Keep published release assets immutable. Ship fixes under a new version.

For local builds use the Windows dependency commands in [.github/workflows/ci.yml](.github/workflows/ci.yml), then `python scripts/create_release.py` and `python scripts/verify_windows.py` on a disposable Windows environment. The test performs a real unattended installation. Outputs are under `dist/assets`. Code signing is not configured.
