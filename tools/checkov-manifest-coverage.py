"""Run inside the pinned Checkov image and emit coverage before graph expansion."""

import json
import os
import sys
from collections import Counter
from pathlib import Path

import yaml
from checkov.kubernetes.kubernetes_utils import create_definitions


def identity(path, document):
    if not isinstance(document, dict):
        raise ValueError("expected a Kubernetes mapping")
    api_version = document.get("apiVersion")
    kind = document.get("kind")
    if not all(isinstance(value, str) and value for value in (api_version, kind)):
        raise ValueError("missing Kubernetes apiVersion or kind")
    metadata = document.get("metadata", {})
    if not isinstance(metadata, dict):
        raise ValueError("expected a metadata mapping")
    return (
        path, api_version, kind, str(metadata.get("namespace", "")),
        str(metadata.get("name", "")), str(metadata.get("generateName", "")),
    )


def coverage(root):
    expected = Counter()
    rejected = []
    for path in sorted(root.rglob("*")):
        if path.suffix not in {".yaml", ".yml", ".json"} or not path.is_file():
            continue
        name = path.relative_to(root).as_posix()
        try:
            with path.open(encoding="utf-8") as handle:
                for document in yaml.safe_load_all(handle):
                    if document is not None:
                        expected[identity(name, document)] += 1
        except yaml.YAMLError as error:
            mark = getattr(error, "problem_mark", None)
            location = f" at line {mark.line + 1}" if mark else ""
            rejected.append(f"{name}: invalid YAML{location}")
        except (OSError, ValueError) as error:
            rejected.append(f"{name}: {error}")

    # The Kubernetes runner uses the same loader before adding synthetic
    # resources such as the Pod represented by a Deployment template.
    definitions, _ = create_definitions(str(root))
    loaded = Counter(
        identity(Path(path).relative_to(root).as_posix(), doc)
        for path, documents in definitions.items()
        for doc in documents
    )
    return {
        "expected": sum(expected.values()),
        "matched": sum((expected & loaded).values()),
        "missing": sorted((expected - loaded).elements()),
        "unexpected": sorted((loaded - expected).elements()),
        "rejected": rejected,
    }


if __name__ == "__main__":
    root = Path(sys.argv[1])
    print("OSAC_CHECKOV_COVERAGE=" + json.dumps(coverage(root)), flush=True)
    os.execvp("checkov", [
        "checkov", "--framework", "kubernetes", "--directory", str(root), "--output", "json",
    ])
