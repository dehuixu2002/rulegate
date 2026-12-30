"""Optional local image reuse for an experiment. Pin both contents and source files."""

import hashlib
import json
import os
from pathlib import Path
import subprocess


def source(work):
    files = []
    for folder, pattern in (("waf-node", "*.go"), ("control-plane", "*.py")):
        files.extend(p for p in (work / folder).glob(pattern) if not p.name.endswith("_test.go"))
        files.append(work / folder / "Dockerfile")
    files.extend(
        work / name for name in ("waf-node/go.mod", "waf-node/go.sum", "control-plane/requirements.txt")
    )
    return hashlib.sha256(
        b"".join(
            str(p.relative_to(work)).encode() + hashlib.sha256(p.read_bytes()).digest() for p in sorted(files)
        )
    ).hexdigest()


def pin(work, services):
    path = os.environ.get("RULEGATE_LOCAL_IMAGES")
    if not path:
        return "--build"
    images = json.loads(Path(path).read_text())[source(work)]
    for key, nodes in (("waf", ("baseline", "canary")), ("api", ("control", "sink", "app"))):
        tag, expected = images[key]
        if (
            not tag.startswith("rgv2")
            or subprocess.check_output(
                ["docker", "image", "inspect", tag, "--format", "{{.Id}}"], text=True
            ).strip()
            != expected
        ):
            raise ValueError("image drift")
        for node in nodes:
            services.setdefault(node, {}).update(image=tag, pull_policy="never")
    return "--no-build"
