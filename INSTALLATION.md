# CodeSentinel v2.2.0-rc.1 — Installation Guide

## Choose a Windows x64 download

Use the windows-release artifact from a successful [CI build](https://github.com/superFRANK666/CodeSentinel/actions/workflows/ci.yml) for this checkout. The stable release does not include the desktop yet.

- **CodeSentinel-Setup-x64-v2.2.0-rc.1.exe** installs the full package for your account. Launch from Start or open `%LOCALAPPDATA%\Programs\CodeSentinel Preview`. Remove it from Installed apps. Configuration, caches and personal reports can remain in the folder.
- **CodeSentinel-Windows-v2.2.0-rc.1.zip** is portable. Extract the entire archive before opening the EXE.
- **CodeSentinel.exe** runs the core CLI and interactive menu without Python. Choose Setup or ZIP for CMD, PowerShell, rules and examples.

Compare the downloaded file's SHA-256 with the matching entry in the release's `checksums.txt`. The v2.2.0-rc.1 preview has GitHub build provenance and no Windows Authenticode signature. Windows may show Unknown publisher. See RELEASE_NOTES.md for verification commands. Use a trusted working directory. The EXE reports 2.2.0-rc.1 with `--version` and the wrapper reports protocol 2.0.0 with `spec-version`.

## Package Contents

- `CodeSentinel.exe` — Core analysis binary (Windows x86-64)
- `codesentinel.ps1` — PowerShell wrapper for automation
- `codesentinel.cmd` — Wrapper launcher (works from CMD and PowerShell)
- `quick_start.bat` — Interactive quick-start script
- `.env.example` — Environment variable configuration template
- `codesentinel.config.json` — Default configuration
- `checksums.txt` — SHA256 checksums for integrity verification
- `docs/` — CLI specification, architecture, and roadmap documentation
- `schemas/` — Machine-readable JSON schema definitions
- `policies/` — Default policy pack
- `rulepacks/` — Rule pack index

## System Requirements

- Windows 10 or Windows 11 (64-bit)
- PowerShell 7+ for the wrapper only (pwsh on PATH)
- Optional: Node.js + ESLint (for enhanced JavaScript/TypeScript analysis)
- Optional: OpenAI API key (for AI-assisted analysis mode)

## Quick Start

### Desktop (recommended)

Use the Start menu or run `CodeSentinel.exe --gui`. The EXE includes Tk. The command-line-only workflow below still works. See [desktop storage and privacy](docs/python-cli.md).

### PowerShell wrapper for CI

1. **Extract the release archive** to your preferred directory
2. **Open PowerShell** and navigate to the extracted directory
3. **Verify installation:**

```powershell
.\codesentinel.cmd spec-version
.\codesentinel.cmd doctor -Format json
.\codesentinel.cmd config-validate
```

4. **Run your first scan:**

```powershell
.\codesentinel.cmd scan . -Format json -Output report.json
```

### Compatibility launcher

1. **Double-click `quick_start.bat`**
2. The desktop opens. Use 报告中心 to compare scans.
3. **Or pass arguments directly:** `quick_start.bat scan . -Format json -Output report.json`

## Configuration

### OpenAI API Setup (Optional)

Required only for AI-assisted analysis (`-AnalyzerMode ai-only` or `hybrid`):

1. **Copy the configuration template:**
   ```cmd
   copy .env.example .env
   ```

2. **Edit `.env`** and add your API key:
   ```
   OPENAI_API_KEY=sk-your-key-here
   ```

### Configuration Options

| Variable | Default | Description |
|----------|---------|-------------|
| `OPENAI_MODEL` | `gpt-4o-mini` | AI model for analysis |
| `REQUEST_TIMEOUT` | `60` | API timeout in seconds |
| `MAX_RETRIES` | `3` | Retry count on API failure |
| `LOG_LEVEL` | `INFO` | Log verbosity (DEBUG/INFO/WARNING/ERROR) |

Analyzer mode is controlled via the CLI: `-AnalyzerMode local-only|ai-only|hybrid`

## Usage

### Command-Line Mode (Wrapper CLI)

```powershell
# Basic scan with JSON report
.\codesentinel.cmd scan C:\project\src -Format json -Output report.json

# SARIF output for CI integration
.\codesentinel.cmd scan C:\project\src -Format sarif -Output report.sarif

# Local-only analysis (no API key needed)
.\codesentinel.cmd scan C:\project\src -AnalyzerMode local-only

# AI-only analysis (requires API key)
.\codesentinel.cmd scan C:\project\src -AnalyzerMode ai-only

# Enable secret + dependency scanning
.\codesentinel.cmd scan C:\project\src -Enable secrets,deps -Format json -Output report.json

# Environment diagnostics
.\codesentinel.cmd doctor -Format json
```

### Interactive Mode

Run `CodeSentinel.exe` without arguments in a terminal for the native text-based interactive menu.

## Integrity Verification

Verify the binary before first use:

```powershell
Get-FileHash .\CodeSentinel.exe -Algorithm SHA256
```

Compare the output against the SHA256 value in `checksums.txt`.

## Troubleshooting

**Program won't start**
- Ensure Windows 10/11 64-bit
- Check if antivirus or system policy is blocking execution
- Only run as administrator if accessing restricted directories

**Dependency issues**
- Run `.\codesentinel.cmd doctor -Format json` to diagnose
- Check status of `CodeSentinel.exe`, `node`, `eslint`, `OPENAI_API_KEY`

**AI analysis not working**
- For the desktop, set OPENAI_API_KEY in the environment before starting. For CLI runs check the working directory’s .env file.
- Check network connectivity
- Use `-AnalyzerMode local-only` as fallback

**Slow analysis**
- Use `-AnalyzerMode local-only` for faster local scans
- Narrow scan scope with `-Include` and `-Exclude` flags
- Use `-Incremental` for subsequent scans

## Support

- **Issues:** [github.com/superFRANK666/CodeSentinel/issues](https://github.com/superFRANK666/CodeSentinel/issues)
- **Documentation:** [github.com/superFRANK666/CodeSentinel](https://github.com/superFRANK666/CodeSentinel)
- **CLI Reference:** `docs/CLI_SPEC_v2.md`

