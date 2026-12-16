"""Atomic, UTF-8 report output for scans and offline review."""

from contextlib import contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Iterable, Iterator


@contextmanager
def report_target(target: Path, inputs: Iterable[Path]) -> Iterator[Path]:
    destination = target.resolve()
    if any(destination == source.resolve() for source in inputs):
        raise ValueError("报告不能覆盖输入文件")
    target.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=target.parent, delete=False) as stream:
        temporary = Path(stream.name)
    try:
        yield temporary
        temporary.replace(target)
    finally:
        temporary.unlink(missing_ok=True)
