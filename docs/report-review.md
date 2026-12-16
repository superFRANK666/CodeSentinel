# Compare saved scans

Use `codesentinel compare BEFORE AFTER` to review two saved CodeSentinel scans. It reads local JSON only. It does not initialize the scanner, load project configuration or plugins, read source files, write a cache or contact the AI provider. The HTML file works offline.

## Try the included example

From a checkout with the Python package installed, run the following commands.

```sh
codesentinel compare examples/review/before.json examples/review/after.json -f html -o reports/changes.html
codesentinel compare examples/review/before.json examples/review/after.json --fail-on-new high --summary-only -f markdown
```

Open `reports/changes.html`. The synthetic example falls from 10 to 9 findings. Two new findings and one escalation still need review. The second command deliberately returns **11** because one new finding and one escalation reach high severity. To see just those two rows, add `--fail-on-new high` to the HTML command and select **只看触发项** in the saved file. The file is written even when the command returns 11 or 12.

## Capture your own pair

In the terminal menu choose **2** for reports. Its actions save a local snapshot without the cache or compare two files and optionally save HTML. Legacy shortcuts **6** and **7** still work. These menu actions ask for new output file names. For a comparison that skips application startup and configuration entirely, use the command directly.

Run from the same project root at both revisions. Use the same scan settings.

```sh
# Before making changes
codesentinel src --no-cache -f snapshot -o reports/before.json

# After making changes
codesentinel src --no-cache -f snapshot -o reports/after.json

# Review a local file, then produce the CI decision
codesentinel compare reports/before.json reports/after.json -f html -o reports/changes.html
codesentinel compare reports/before.json reports/after.json --fail-on-new high -f json -o reports/decision.json
```

The installed command, `python main.py` and a freshly built `CodeSentinel.exe` accept the same arguments. If a scan target is literally named `compare`, use `./compare` or `-- compare` to pass it as a path.

| Option | Effect |
| --- | --- |
| `-f`, `--format` | Choose `console` (default), `json`, `markdown` or `html`. |
| `-o`, `--output` | Write to a file atomically. Omit to print the report alone on stdout. Neither input may be overwritten. |
| `--fail-on-new LEVEL` | Count new and escalated findings at or above `info`, `low`, `medium`, `high` or `critical`. The gate is off by default. |
| `--summary-only` | Omit file paths, rule names, per-item changes and the affected file list, including from the HTML source. |
| `--before-root`, `--after-root` | Strip a directory prefix from every reported path on the corresponding side. These directories do not need to exist. |

The HTML status counters filter the table. Combine a status with search, severity or **位置变化**. Severity uses this scan's value where available and the previous value for missing rows. Printing includes every page of the filtered results. With JavaScript disabled the full table remains readable.

### Inputs and privacy

- Use two Python JSON scans, two [snapshots](../schemas/snapshot.schema.json), or one of each. Two full Windows wrapper JSON reports can also be compared with each other. The two report families use different file and rule semantics. A baseline, cache index, portfolio report, SARIF document or previous comparison cannot serve as a scan.
- Each input must be a regular UTF-8 JSON file up to 64 MiB. A UTF-8 BOM is accepted. Invalid counts, duplicate paths, malformed values and parent-directory traversal are rejected. Compare artifacts from a trusted source. The format does not authenticate reports or prove that two scans used the same code revision.
- Snapshots contain relative file paths, statuses, rule labels, severity levels, line numbers and optional SHA-256 digests of trimmed snippets. Source text, descriptions, timestamps, recommendations and configuration are omitted. Digests can reveal equality and may be guessable for short snippets. Treat snapshots as internal artifacts. Set `report.include_code_snippets` to `false` to omit snippet digests and use location-only matching. Use `--no-cache` to avoid retaining raw cached results while scanning.
- A detailed comparison includes file names and rule labels, which may be sensitive. It never includes snippet digests or evidence text. For shared CI summaries use `--summary-only`. The existing AI and hybrid scan modes can still transmit source to providers during the scan.
- Paths use forward slashes and preserve case. The default root is the working directory. For a single target outside it, the root is the target directory or the parent of a single file. Run multiple targets from a common root. New Python JSON reports keep `file_path` and add `project_path` where needed. For older absolute paths, specify the original roots explicitly.

```sh
codesentinel compare before.json after.json --before-root 'C:\work\app' --after-root /build/app
```

### Windows wrapper

Use a matching wrapper and executable built from this revision. The wrapper puts the **current** report in the target position. Its `-DiffFrom` input for this command is the previous report.

```powershell
.\codesentinel.cmd compare current.json -DiffFrom previous.json -Format html -Output changes.html -FailOn high
.\codesentinel.cmd compare current.json -DiffFrom previous.json -Format markdown -SummaryOnly
```

The wrapper accepts `-BeforeRoot`, `-AfterRoot` and `-ErrorFormat text|json`. It bypasses scan configuration, so scan profile thresholds do not apply. To create a compact snapshot directly, use `.\CodeSentinel.exe src --no-cache -f snapshot -o current.json`.

## Read the result

Each observation participates in at most one match. Exact file, rule, line and column matches are preferred with matching snippet digests. A unique remaining digest for the same file and rule can follow a line move. When evidence is missing the fallback requires an exact location. Two different known digests at the same location are treated as a replacement. Equal snippets can be ambiguous, especially when a detector only reports a function name. The comparison cannot reliably track renames, edited snippets or every line shift.

| JSON status | Meaning |
| --- | --- |
| `new` | Observed only in the current scan. |
| `escalated`, `reduced` | Matched with a higher or lower severity. |
| `unchanged` | Matched with the same severity. The position may have changed. |
| `absent` | Previously observed in a rescanned file and no longer reported. Confirm the fix separately. |
| `unverified` | An unmatched observation with insufficient coverage to classify. |

`summary.moved` overlaps matched statuses. Counts in `summary.before` and `summary.after` describe the two input reports. A comparison can contain more rows than either input.

The [JSON comparison](../schemas/compare.schema.json) includes `severity`, `coverage.reasons`, `gate.matches`, `gate.exit_code` and, in detailed mode, `changes[].triggers_gate`. Preserve the process exit code even when saving the report.

| Python / EXE | Wrapper | Meaning |
| --- | --- | --- |
| 0 | 0 | Complete comparison with the gate off or no matching regressions. |
| 11 | 11 | At least one new or escalated finding reaches the specified level. Existing high-severity findings alone do not fail this gate. |
| 12 | 12 | Limited comparison. Takes precedence over 11, even when no threshold is set. |
| 2 | 20 | Invalid arguments, unreadable input or incompatible report families. |
| 1 | 40 | Output failure. The Windows wrapper uses 50 if the executable is absent. |

A missing or incomplete file blocks a clean outcome, including intentional deletions. Other completely rescanned Python files remain comparable. Differing analyzers or severity settings, older reports missing the minimum severity, an empty selection, or a gate below the scan minimum also block a clean outcome. The wrapper reports only a digest of the selection. A changed digest, incremental scan, baseline filter, changed policy settings or incomplete scope prevents a full comparison. Inspect `coverage.reasons` and rerun comparable full scans before accepting a new reference.

## GitHub Actions summary

This step assumes the two trusted reports are already present. The comparison writes the aggregate Markdown directly to the current step's summary and returns the gate status.

```yaml
- name: Review scan changes
  shell: bash
  run: |
    codesentinel compare reports/before.json reports/after.json \
      --summary-only --fail-on-new high --format markdown >> "$GITHUB_STEP_SUMMARY"
```
