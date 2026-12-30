"""Build a reproducible source ZIP using the reviewed workspace file list."""

from pathlib import Path
from zipfile import ZipFile, ZipInfo
import uuid
import hashlib
import re

ROOT = Path(__file__).resolve().parents[1]
LIST = "config/package-v1.txt"
ALLOWED = re.compile(
    r"\.github/workflows/checks\.yml|\.gitignore|Makefile|README\.md|compose\.yaml|requirements-dev\.txt|"
    r"config/(routes\.json|package-v1\.txt)|policies/(baseline|canary)/policy\.conf|envoy/envoy\.yaml|"
    r"(scripts|tests|control-plane)/[a-z0-9_]+\.py|control-plane/(Dockerfile|requirements\.txt)|"
    r"corpora/[a-z0-9_]+\.json|waf-node/(Dockerfile|[a-z0-9_]+\.go|go\.(mod|sum))"
)


def main():
    names = (ROOT / LIST).read_text().splitlines()
    required = {
        LIST,
        "config/routes.json",
        ".github/workflows/checks.yml",
        "tests/test_audit.py",
        "corpora/lab_demo.json",
        "corpora/synthetic_v1.json",
        "scripts/acceptance.py",
    }
    if names != sorted(set(names)) or not required.issubset(names):
        raise ValueError("invalid package manifest")
    output = ROOT / "reports"
    output.mkdir(exist_ok=True)
    path = output / ("." + uuid.uuid4().hex + ".tmp")
    with ZipFile(path, "w") as archive:
        for name in names:
            source = ROOT / name
            if not ALLOWED.fullmatch(name) or source.resolve() != source or not source.is_file():
                raise ValueError("unsafe or missing package member")
            info = ZipInfo(name)
            info.external_attr = 0o100644 << 16
            data = source.read_bytes()
            if re.search(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----", data):
                raise ValueError("unexpected private key")
            archive.writestr(info, data)
    with ZipFile(path) as archive:
        if archive.testzip() or archive.namelist() != names:
            raise ValueError("archive verification failed")
        for name in names:
            if archive.read(name) != (ROOT / name).read_bytes():
                raise ValueError("source changed")
    checksum = hashlib.sha256(path.read_bytes()).hexdigest()
    final = output / ("rulegate-v2-" + checksum + ".zip")
    path.replace(final)
    print(final, len(names), checksum)


if __name__ == "__main__":
    main()
