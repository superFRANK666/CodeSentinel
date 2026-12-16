"""Linux CI smoke test with a single CPU, 384 MiB address space and 64 file descriptors."""

import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import tempfile


def limit_child():
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    for limit, target in ((resource.RLIMIT_AS, 384 * 1024**2), (resource.RLIMIT_NOFILE, 64)):
        _, hard = resource.getrlimit(limit)
        resource.setrlimit(limit, (target, hard))


def main():
    if sys.platform != "linux":
        raise SystemExit("Requires Linux for sched_setaffinity and RLIMIT_AS")
    cli = Path(__file__).resolve().parents[1] / "main.py"
    with tempfile.TemporaryDirectory() as work:
        source = Path(work) / "src"
        source.mkdir()
        names = [f"item_{i:04}.py" for i in range(1000)]
        for name in names:
            (source / name).write_text("value = 1\n", encoding="utf-8")
        for expected_hits in (0, len(names)):
            run = subprocess.run(
                [sys.executable, cli, "src", "--workers", "1", "--format", "json", "--quiet"],
                cwd=work, preexec_fn=limit_child, timeout=90, check=True, stdout=subprocess.PIPE,
            )
            (Path(work) / f"{expected_hits}.json").write_bytes(run.stdout)
            report = json.loads(run.stdout)
            assert report["summary"]["failed_files"] == 0
            assert report["summary"]["cache_hits"] == expected_hits
            assert [Path(row["file_path"]).name for row in report["results"]] == names
            peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024
            print(f"files={len(names)} cache_hits={expected_hits} peak_rss_mib={peak:.1f}")
        comparison = subprocess.run(
            [sys.executable, cli, "compare", "0.json", f"{len(names)}.json",
             "-f", "json", "--fail-on-new", "low"],
            cwd=work, preexec_fn=limit_child, timeout=30, check=True, stdout=subprocess.PIPE,
        )
        review = json.loads(comparison.stdout)
        assert review["coverage"]["complete"] and review["gate"]["decision"] == "pass"
        assert not review["changes"]
        print(f"offline comparison passed for {len(names)} files")


if __name__ == "__main__":
    main()
