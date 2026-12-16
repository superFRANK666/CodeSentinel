# Python CLI

Install from the checkout with Python 3.10 or later in an isolated environment.

```sh
python -m pip install .
codesentinel src --format html --output reports/audit.html
codesentinel src --workers 2 --progress --format json > reports/audit.json
codesentinel --clear-cache
```

The installed command and `python main.py` share the same parser. Run either without paths in a terminal to open the interactive menu. The Windows distribution adds a separate PowerShell 7 wrapper with policy decisions, SARIF, baselines and portfolio reports. It still needs the release executable.

## Desktop and single-pass exports

Run `codesentinel --gui` with Tk and a display. Desktop scans use the same executable and parser in a separate process. The desktop working directory is `%LOCALAPPDATA%/CodeSentinel/desktop` on Windows or `~/.local/share/CodeSentinel/desktop` elsewhere. Desktop settings, cache and reports stay there. The desktop reads AI credentials from the environment. Its settings do not rewrite CLI configuration. Use the terminal for custom scope flags, or the PowerShell wrapper for batch policies and SARIF.

To produce both outputs from one scan, use `codesentinel src -f html -o audit.html --save-snapshot first.json`. Use a new snapshot filename. Incomplete scans keep available results and still return 1.

## Offline review

Use `codesentinel src --no-cache -f snapshot -o reports/before.json` to capture a compact scan. Save a second snapshot after editing and run `codesentinel compare reports/before.json reports/after.json -f html -o reports/changes.html`. The [review guide](report-review.md) explains supported inputs, `--fail-on-new`, aggregate-only output and comparison exit codes 11 and 12.

## Interpreting results

- Python exits with 0 on a completed scan, even with findings, 1 on an incomplete scan or runtime error, 2 on invalid arguments and 130 on interruption. Use the Windows wrapper for policy exit codes.
- JSON on stdout contains the report alone. Logs and progress go to stderr. Inspect `summary.failed_files`, `summary.cache_hits` and `results[].analysis_status`. Partial hybrid results retain the local findings.
- HTML is self-contained. Filter by path or focus on files with findings and incomplete scans. The per-file entries work without JavaScript.
- Scope excludes symbolic links, nested .git, .venv and node_modules directories and files larger than 1024 KB by default. Use `--include '*.py'` for Python-only scans. A zero finding count describes only the selected files.
- Use `--config custom.json` or `--config custom.yaml` for Python settings. See [the Python defaults](../config/default.json). The wrapper uses a separate [configuration](../codesentinel.config.json). Both the Python configuration setting `analyzer.max_file_size` and CLI option `--max-file-size` use KB.
- The default engine runs locally. Explicit Python AI or hybrid mode can send source to the configured provider. The default basic redaction uses patterns and can miss sensitive text. Keep sensitive work local. Use a trusted working directory for configuration and .env files. Plugins require an explicit trusted `CODESENTINEL_PLUGIN_DIR`.
- Local Python cache files under `.codesentinel/python-cache` and reports can contain snippets. Use `--no-cache` to disable reads and writes. Clear older caches separately after checking their contents. The command no longer deletes the generic cache directory.

## Resource and network limits

Use `--workers 1` to limit file concurrency and the local detector pool on smaller machines. The Python AI timeout (`analyzer.api_timeout` or `REQUEST_TIMEOUT`, in seconds) covers one file including retries and backoff. Set `MAX_RETRIES=0` to disable retries. Failed or partial scans are excluded from the cache. Incomplete local and chunked results use a score of -1 when a reliable score is unavailable. Check the status before interpreting a score.

The optional in-memory SimpleAuthManager accepts only keys registered with `add_api_key`. It is separate from provider authentication and does not manage OpenAI credentials.

## Optional JavaScript and TypeScript tooling

Install Node.js and the following packages in a trusted tools directory outside the scanned tree. The example uses the ESLint 9 line compatible with eslint-plugin-react 7. ESLint 9 is deprecated. ESLint 10 cannot be substituted until the React plugin supports it or is replaced.

```sh
export CODESENTINEL_ESLINT_DIR="$HOME/.codesentinel-tools"
npm install --prefix "$CODESENTINEL_ESLINT_DIR" eslint@9 @eslint/js@9 eslint-plugin-security@3 eslint-plugin-react@7 @typescript-eslint/parser@8 typescript@5 globals@16
codesentinel app.ts --format json
```

In PowerShell set `$env:CODESENTINEL_ESLINT_DIR = "$HOME/.codesentinel-tools"` and use `$env:CODESENTINEL_ESLINT_DIR` in the npm command. The bundled runner reads source from stdin and uses its own rules. It limits concurrent Node processes to two. Missing tools, parse failures and timeouts are marked as incomplete. TypeScript linting is syntax-based and does not perform type checking.
