"""Fetch a flat Windows CI artifact by run and verify the API digest before extraction."""

import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
from zipfile import ZipFile


def fetch(name, destination):
    run = os.environ.get("BUILD_RUN_ID") or os.environ["GITHUB_RUN_ID"]
    if not run.isdecimal() or name not in {"windows-release", "windows-provenance"}:
        raise ValueError("Unexpected run or artifact")
    api = ["gh", "api"]
    base = f"repos/{os.environ['GITHUB_REPOSITORY']}/actions"
    results = json.loads(subprocess.check_output([*api, f"{base}/runs/{run}/artifacts?name={name}"]))
    item, = results["artifacts"]
    if item["name"] != name or item["expired"]:
        raise ValueError("Artifact unavailable")
    data = subprocess.check_output([*api, f"{base}/artifacts/{item['id']}/zip"])
    if "sha256:" + hashlib.sha256(data).hexdigest() != item["digest"]:
        raise ValueError("Artifact digest mismatch")
    with ZipFile(io.BytesIO(data)) as archive:
        for filename in archive.namelist():
            if filename in {".", ".."} or any(c in filename for c in "/\\:"):
                raise ValueError("Expected a flat artifact")
        destination.mkdir(parents=True, exist_ok=False)
        archive.extractall(destination)
    print("Verified", name, item["digest"])


if __name__ == "__main__":
    fetch(sys.argv[1], Path(sys.argv[2]))
