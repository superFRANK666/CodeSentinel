# First scan

From the root of a trusted checkout, use Python 3.10+ in a virtual environment.

```sh
python -m pip install .
codesentinel --gui
```

The GUI needs Tk and a graphical session. Choose a file or directory, leave 本地扫描 selected and click 开始扫描. Open the resulting HTML in 报告中心. Select two scans of the same project to compare them. Reports can contain source excerpts. Export only to trusted locations.

## Terminal workflow

```sh
codesentinel src -f html -o reports/audit.html --save-snapshot reports/first.json
codesentinel compare examples/review/before.json examples/review/after.json -f html -o reports/changes.html
```

The first command saves a report and a compact snapshot from one scan. Use a fresh snapshot name each time. The second command works offline with sample data. See [CLI options](../docs/python-cli.md), [review semantics](../docs/report-review.md) and [Windows installation](../INSTALLATION.md).
