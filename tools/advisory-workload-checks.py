#!/usr/bin/env python3
"""Report-only Helm, schema, and workload-scanner checks for OSAC-8745."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "osac-installer"
KUBECONFORM_VERSION = "0.8.0"
KUBECONFORM_URL = (
    "https://github.com/yannh/kubeconform/releases/download/v0.8.0/"
    "kubeconform-linux-amd64.tar.gz"
)
KUBECONFORM_SHA256 = "9bc2bffbf71f261128533edaf912153948b7ff238f9a531ae6d34466ec287883"
KUBELINTER_VERSION = "0.8.3"
KUBELINTER_URL = (
    "https://github.com/stackrox/kube-linter/releases/download/v0.8.3/"
    "kube-linter-linux"
)
KUBELINTER_SHA256 = "618d299a3e2839c8ca9d86fce0db617be0fba41f0fecbbbfb7fbf1c04299fae1"
CHECKOV_VERSION = "3.4.14"
CHECKOV_IMAGE = (
    "docker.io/bridgecrew/checkov@sha256:"
    "88a33c2e04916457842d798cba680a7e1aaaec265235a272e2308a68d94caaee"
)
KUBERNETES_SCHEMA = (
    "https://raw.githubusercontent.com/yannh/kubernetes-json-schema/"
    "9680ca44334f09af1a899226a45d7ec49946998c/"
    "{{.NormalizedKubernetesVersion}}-standalone{{.StrictSuffix}}/"
    "{{.ResourceKind}}{{.KindSuffix}}.json"
)
OPENSHIFT_KUBERNETES_FALLBACK_SCHEMA = (
    "https://raw.githubusercontent.com/yannh/kubernetes-json-schema/"
    "9680ca44334f09af1a899226a45d7ec49946998c/"
    "v1.30.0-standalone-strict/{{.ResourceKind}}{{.KindSuffix}}.json"
)
CRD_SCHEMA = (
    "https://raw.githubusercontent.com/datreeio/CRDs-catalog/"
    "d2e317b7e8745be8edec578f8fab731be1a4a345/"
    "{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json"
)
OPENSHIFT_SCHEMA_ASSETS = {
    "route-route-v1.json": (
        "https://openshiftjsonschema.dev/v4.17.0-standalone-strict/route-route-v1.json",
        "0fc3a2b26268d6e9e9a9ef36823a15cb30b58f4cb9286232d20cb4c83b7d8f63",
    ),
    "securitycontextconstraints-security-v1.json": (
        "https://openshiftjsonschema.dev/v4.17.0-standalone-strict/securitycontextconstraints-security-v1.json",
        "39b5b6babdd2294a7c5f5d657561b3c736e4d428c702fa75ca70dc9da3acc06b",
    ),
}
KUBERNETES_HANDOFF_GVKS = (
    "route.openshift.io/v1/Route",
    "security.openshift.io/v1/SecurityContextConstraints",
)
KUBERNETES_HANDOFF_RESOURCES = {
    ("route.openshift.io/v1", "Route"),
    ("security.openshift.io/v1", "SecurityContextConstraints"),
}
KUBECONFORM_STATUSES = {
    "statusValid",
    "statusInvalid",
    "statusError",
    "statusSkipped",
}

COMPONENT_CHARTS = [
    ("osac-operator", "operator-crds", None),
    ("osac-operator", "operator", None),
    ("bare-metal-fulfillment-operator", "operator-crds", None),
    ("bare-metal-fulfillment-operator", "operator", None),
    ("fulfillment-service", "service", "ci-values.yaml"),
    ("osac-aap", "aap", None),
    ("osac-csi-driver", "csi-driver", None),
    ("osac-csi-driver", "csi-backends", "ci-values.yaml"),
    ("osac-metering", "osac-metering", None),
]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verified_download(url: str, expected_sha: str, destination: Path) -> bytes:
    if destination.exists():
        data = destination.read_bytes()
        if sha256(data) == expected_sha:
            return data
        destination.unlink()
    request = urllib.request.Request(url, headers={"User-Agent": "osac-advisory-checks"})
    with urllib.request.urlopen(request, timeout=90) as response:
        data = response.read()
    actual_sha = sha256(data)
    if actual_sha != expected_sha:
        raise RuntimeError(f"SHA-256 mismatch for {url}: expected {expected_sha}, got {actual_sha}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(data)
    return data


def prepare_openshift_schemas(cache: Path, report: Report) -> Path | None:
    started = time.monotonic()
    schema_dir = cache / "openshift-v4.17.0-standalone-strict"
    try:
        schema_dir.mkdir(parents=True, exist_ok=True)
        for filename, (url, expected_sha) in OPENSHIFT_SCHEMA_ASSETS.items():
            content = verified_download(url, expected_sha, cache / "schema-downloads" / filename)
            (schema_dir / filename).write_bytes(content)
        report.add(
            "OpenShift 4.17 schemas",
            "clean",
            "downloaded and SHA-256 verified Route and SecurityContextConstraints schemas",
            time.monotonic() - started,
        )
        return schema_dir
    except Exception as error:
        report.add("OpenShift 4.17 schemas", "incomplete", str(error), time.monotonic() - started)
        return None


def openshift_schema_template(schema_dir: Path) -> str:
    return str(schema_dir / "{{.ResourceKind}}{{.KindSuffix}}.json")


class Report:
    def __init__(self, summary_path: Path | None) -> None:
        self.items: list[dict[str, Any]] = []
        self.summary_path = summary_path

    def add(self, name: str, state: str, detail: str, seconds: float | None = None) -> None:
        item = {"name": name, "state": state, "detail": detail, "seconds": seconds}
        self.items.append(item)
        duration = f" ({seconds:.2f}s)" if seconds is not None else ""
        print(f"[{state.upper()}] {name}{duration}: {detail}", flush=True)

    def write_summary(self) -> None:
        lines = ["## Advisory Helm and workload checks", "", "| Check | State | Time | Details |", "|---|---|---:|---|"]
        for item in self.items:
            seconds = "—" if item["seconds"] is None else f"{item['seconds']:.2f}s"
            detail = str(item["detail"]).replace("|", "\\|").replace("\n", " ")
            lines.append(f"| {item['name']} | **{item['state'].upper()}** | {seconds} | {detail} |")
        if self.summary_path:
            try:
                self.summary_path.parent.mkdir(parents=True, exist_ok=True)
                with self.summary_path.open("a", encoding="utf-8") as handle:
                    handle.write("\n".join(lines) + "\n")
            except OSError as error:
                print(f"Could not write workflow summary: {error}", file=sys.stderr)


def run_command(
    command: list[str],
    cwd: Path | None = None,
    timeout: int = 900,
    env: dict[str, str] | None = None,
    merge_stderr: bool = True,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=cwd,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT if merge_stderr else subprocess.PIPE,
        timeout=timeout,
        env=env,
        check=False,
    )


def print_output(title: str, output: str) -> None:
    print(f"--- {title} ---", flush=True)
    if output:
        print(output.rstrip(), flush=True)
    else:
        print("(no output)", flush=True)


def container_command(engine: str, arguments: list[str]) -> tuple[list[str], dict[str, str] | None]:
    if Path(engine).name != "podman":
        return [engine, *arguments], None
    state = Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "osac-advisory-workload-checks" / "podman"
    runtime = state / "runtime"
    runtime.mkdir(parents=True, exist_ok=True)
    runtime.chmod(0o700)
    for name in ("storage", "runroot", "tmp"):
        (state / name).mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["XDG_RUNTIME_DIR"] = str(runtime)
    return [
        engine,
        "--root", str(state / "storage"),
        "--runroot", str(state / "runroot"),
        "--tmpdir", str(state / "tmp"),
        *arguments,
    ], env


def install_tools(cache: Path, report: Report) -> dict[str, Path | str | None]:
    result: dict[str, Path | str | None] = {
        "kubeconform": None,
        "kube-linter": None,
        "checkov_engine": None,
        "openshift_schema": None,
    }
    bin_dir = cache / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)

    kubeconform = bin_dir / "kubeconform"
    try:
        archive_bytes = verified_download(KUBECONFORM_URL, KUBECONFORM_SHA256, cache / "kubeconform.tar.gz")
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as archive:
            member = next(item for item in archive.getmembers() if Path(item.name).name == "kubeconform")
            stream = archive.extractfile(member)
            if stream is None:
                raise RuntimeError("kubeconform release archive has no executable")
            kubeconform.write_bytes(stream.read())
        kubeconform.chmod(0o755)
        version = run_command([str(kubeconform), "-v"], timeout=30)
        print_output("kubeconform version", version.stdout)
        if version.returncode or KUBECONFORM_VERSION not in version.stdout:
            raise RuntimeError("kubeconform version verification failed")
        result["kubeconform"] = kubeconform
        report.add("kubeconform setup", "clean", f"verified v{KUBECONFORM_VERSION}")
    except Exception as error:  # setup failures are report-only
        report.add("kubeconform setup", "incomplete", str(error))

    kube_linter = bin_dir / "kube-linter"
    try:
        verified_download(KUBELINTER_URL, KUBELINTER_SHA256, kube_linter)
        kube_linter.chmod(0o755)
        version = run_command([str(kube_linter), "version"], timeout=30)
        print_output("kube-linter version", version.stdout)
        if version.returncode or KUBELINTER_VERSION not in version.stdout:
            raise RuntimeError("KubeLinter version verification failed")
        result["kube-linter"] = kube_linter
        report.add("KubeLinter setup", "clean", f"verified v{KUBELINTER_VERSION}")
    except Exception as error:  # setup failures are report-only
        report.add("KubeLinter setup", "incomplete", str(error))

    engine = shutil.which("docker") or shutil.which("podman")
    if engine:
        try:
            command, env = container_command(engine, ["run", "--rm", CHECKOV_IMAGE, "--version"])
            version = run_command(command, timeout=180, env=env)
            print_output("Checkov version", version.stdout)
            if version.returncode or CHECKOV_VERSION not in version.stdout:
                details = version.stdout.strip()[-500:] or f"container engine exited {version.returncode}"
                raise RuntimeError(f"pinned Checkov image setup/version check failed: {details}")
            result["checkov_engine"] = engine
            report.add("Checkov setup", "clean", f"{Path(engine).name}; verified v{CHECKOV_VERSION} image digest")
        except Exception as error:
            report.add("Checkov setup", "incomplete", str(error))
    else:
        report.add("Checkov setup", "incomplete", "Docker or Podman is required for the pinned Checkov image")
    result["openshift_schema"] = prepare_openshift_schemas(cache, report)
    return result


def parse_json_output(output: str, tool_name: str) -> dict[str, Any]:
    try:
        start = output.index("{")
        return json.loads(output[start:])
    except (ValueError, json.JSONDecodeError) as error:
        excerpt = output.strip()[-500:] or "(no output)"
        raise RuntimeError(f"{tool_name} did not produce valid JSON: {error}; output: {excerpt}") from error


def run_kubeconform(
    binary: Path,
    manifests: Path,
    schema: str,
    version: str,
    cache: Path,
    handoff_kinds: tuple[str, ...] = (),
    fallback_schemas: tuple[str, ...] = (),
) -> tuple[int, dict[str, Any], str]:
    cache.mkdir(parents=True, exist_ok=True)
    command = [
        str(binary), "-strict", "-summary", "-verbose", "-output", "json",
        "-kubernetes-version", version,
        "-schema-location", schema,
    ]
    for fallback_schema in (*fallback_schemas, CRD_SCHEMA):
        command.extend(["-schema-location", fallback_schema])
    command.extend(["-cache", str(cache)])
    if handoff_kinds:
        command.extend(["-skip", ",".join(handoff_kinds)])
    command.append(str(manifests))
    process = run_command(command, timeout=900)
    return process.returncode, parse_json_output(process.stdout, "kubeconform"), process.stdout


def checkov_command(engine: str, target: Path) -> tuple[list[str], dict[str, str] | None]:
    # Only mount generated files and fixtures. Podman needs a private SELinux
    # label to let the container read them on enforcing hosts.
    mount_mode = "ro,Z" if Path(engine).name == "podman" else "ro"
    coverage_script = (ROOT / "tools/checkov-manifest-coverage.py").read_text(encoding="utf-8")
    return container_command(engine, [
        "run", "--rm", "--entrypoint", "python3",
        "--volume", f"{target.resolve()}:/osac-manifests:{mount_mode}",
        "--workdir", "/tmp",
        CHECKOV_IMAGE,
        "-c", coverage_script, "/osac-manifests",
    ])


def run_checkov(engine: str, target: Path) -> tuple[int, dict[str, Any], dict[str, Any], list[str]]:
    command, env = checkov_command(engine, target)
    process = run_command(command, timeout=900, env=env, merge_stderr=False)
    if process.stderr.strip():
        print_output("Checkov diagnostics", process.stderr)
    diagnostics = [
        line for line in process.stderr.splitlines()
        if "Kubernetes skipping " in line
    ]
    prefix = "OSAC_CHECKOV_COVERAGE="
    coverage_lines = [line for line in process.stdout.splitlines() if line.startswith(prefix)]
    if len(coverage_lines) != 1:
        raise RuntimeError("Checkov did not report original manifest coverage")
    coverage = json.loads(coverage_lines[0].removeprefix(prefix))
    output = process.stdout.replace(coverage_lines[0], "", 1)
    return process.returncode, parse_json_output(output, "Checkov"), coverage, diagnostics


def complete_checkov_coverage(coverage: dict[str, Any]) -> bool:
    return (
        coverage["expected"] > 0
        and coverage["expected"] == coverage["matched"]
        and coverage["graph_expected"] > 0
        and coverage["graph_expected"] == coverage["graph_matched"]
        and not any(coverage[key] for key in ("missing", "unexpected", "rejected"))
        and not any(coverage[key] for key in ("graph_missing", "unsupported"))
    )


def result_resources(report_data: dict[str, Any]) -> list[dict[str, Any]]:
    resources = report_data.get("resources")
    if not isinstance(resources, list):
        return []
    # Kubeconform emits these verbose records for empty documents without
    # counting them in the summary. Keep unknown or malformed records.
    return [
        item for item in resources
        if not (
            isinstance(item, dict)
            and isinstance(item.get("filename"), str)
            and all(item.get(key) == "" for key in ("kind", "name", "version", "status", "msg"))
            and "validationErrors" not in item
        )
    ]


def valid_kubeconform_report(report_data: dict[str, Any]) -> bool:
    summary = report_data.get("summary")
    resources = result_resources(report_data)
    if not isinstance(summary, dict) or not resources:
        return False
    required_counts = ("valid", "invalid", "errors", "skipped")
    if any(type(summary.get(key)) is not int or summary[key] < 0 for key in required_counts):
        return False
    if any(
        not isinstance(item, dict)
        or not isinstance(item.get("filename"), str)
        or not isinstance(item.get("kind"), str)
        or not isinstance(item.get("version"), str)
        or item.get("status") not in KUBECONFORM_STATUSES
        for item in resources
    ):
        return False
    status_counts = Counter(item["status"] for item in resources)
    return (
        status_counts["statusValid"] == summary["valid"]
        and status_counts["statusInvalid"] == summary["invalid"]
        and status_counts["statusError"] == summary["errors"]
        and status_counts["statusSkipped"] == summary["skipped"]
        and sum(summary[key] for key in required_counts) == len(resources)
    )


def count_manifest_objects(manifests: Path) -> tuple[int, int]:
    files = sorted(path for path in manifests.rglob("*.yaml") if path.is_file())
    count = 0
    for path in files:
        content = path.read_text(encoding="utf-8")
        for document in re.split(r"(?m)^\s*---\s*(?:#.*)?$", content):
            has_api_version = re.search(r"(?m)^apiVersion:\s*\S+", document)
            has_kind = re.search(r"(?m)^kind:\s*\S+", document)
            if has_api_version and has_kind:
                count += 1
    return len(files), count


def checkov_failures(report_data: dict[str, Any]) -> list[dict[str, Any]]:
    results = report_data.get("results", {})
    if not isinstance(results, dict):
        return []
    failed = results.get("failed_checks", [])
    return failed if isinstance(failed, list) else []


def valid_checkov_report(report_data: dict[str, Any]) -> bool:
    results = report_data.get("results")
    summary = report_data.get("summary")
    if not isinstance(summary, dict) or not isinstance(results, dict):
        return False
    if report_data.get("check_type") != "kubernetes":
        return False
    count = summary.get("resource_count")
    if type(count) is not int or count < 0:
        return False
    for key in ("passed", "failed", "skipped", "parsing_errors"):
        entries = results.get(key if key == "parsing_errors" else f"{key}_checks")
        if not isinstance(entries, list) or type(summary.get(key)) is not int or summary[key] != len(entries):
            return False
    return True


def kube_linter_rejection_messages(output: str) -> list[str]:
    return [
        line.strip()
        for line in output.splitlines()
        if re.search(
            r"failed-to-load-object|failed to (?:load|parse|decode)|"
            r"(?:error|failed) (?:while )?unmarshaling|invalid resource",
            line,
            re.IGNORECASE,
        )
    ]


def kube_linter_finding_count(output: str) -> int | None:
    match = re.search(r"found\s+(\d+)\s+lint errors?", output, re.IGNORECASE)
    if match:
        return int(match.group(1))
    if any(line.strip() == "No lint errors found!" for line in output.splitlines()):
        return 0
    return None


def relative_path(raw_path: str, base: Path) -> str:
    raw_path = raw_path.replace("/osac-manifests/", "")
    try:
        return str(Path(raw_path).resolve().relative_to(base.resolve()))
    except (OSError, ValueError):
        return raw_path


def finding_breakdown(kube_linter_output: str, manifests: Path) -> tuple[Counter[str], Counter[str]]:
    rules: Counter[str] = Counter()
    files: Counter[str] = Counter()
    for line in kube_linter_output.splitlines():
        marker = "(check: "
        if marker not in line:
            continue
        path = relative_path(line.split(":", 1)[0], manifests)
        check = line.split(marker, 1)[1].split(",", 1)[0]
        rules[check] += 1
        files[path] += 1
    return rules, files


def write_fixture(directory: Path, filename: str, content: str) -> Path:
    path = directory / filename
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


CLEAN_FIXTURE = """apiVersion: v1
kind: ConfigMap
metadata:
  name: advisory-clean-fixture
  namespace: advisory-fixtures
data:
  mode: clean
"""

BAD_SCHEMA_FIXTURE = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: advisory-bad-schema
spec:
  replicas: not-an-integer
  selector:
    matchLabels:
      app: advisory-bad-schema
  template:
    metadata:
      labels:
        app: advisory-bad-schema
    spec:
      containers:
        - name: app
          image: nginx:1.27
"""

BAD_CONFIGMAP_FIXTURE = """apiVersion: v1
kind: ConfigMap
metadata:
  name: advisory-bad-configmap
data:
  mode: 42
"""

OPENSHIFT_ROUTE_FIXTURE = """apiVersion: route.openshift.io/v1
kind: Route
metadata:
  name: advisory-route-fixture
spec:
  to:
    kind: Service
    name: advisory-service
  port:
    targetPort: http
  tls:
    termination: edge
"""

BAD_OPENSHIFT_ROUTE_FIXTURE = """apiVersion: route.openshift.io/v1
kind: Route
metadata:
  name: advisory-route-fixture
spec:
  host: 42
  to:
    kind: Service
    name: advisory-service
  port:
    targetPort: http
  tls:
    termination: edge
"""

CRD_SERVICE_MONITOR_FIXTURE = """apiVersion: monitoring.coreos.com/v1
kind: ServiceMonitor
metadata:
  name: advisory-servicemonitor-fixture
spec:
  selector:
    matchLabels:
      app: advisory-fixture
  endpoints:
    - port: metrics
      path: /metrics
      interval: 60s
"""

BAD_CRD_SERVICE_MONITOR_FIXTURE = """apiVersion: monitoring.coreos.com/v1
kind: ServiceMonitor
metadata:
  name: advisory-servicemonitor-fixture
spec:
  selector:
    matchLabels:
      app: advisory-fixture
  endpoints:
    - port: metrics
      path: /metrics
      interval: 60s
  sampleLimit: not-an-integer
"""

BAD_WORKLOAD_FIXTURE = """apiVersion: v1
kind: Pod
metadata:
  name: advisory-known-bad
spec:
  containers:
    - name: app
      image: nginx:latest
"""


def check_schema_fixture(
    name: str,
    binary: Path,
    fixture_root: Path,
    clean_content: str,
    bad_content: str,
    schema: str,
    version: str,
    cache: Path,
    report: Report,
    fallback_schemas: tuple[str, ...] = (),
) -> bool:
    started = time.monotonic()
    try:
        clean = write_fixture(fixture_root / "clean", "manifest.yaml", "---\n# Empty document\n---\n" + clean_content)
        bad = write_fixture(fixture_root / "bad", "manifest.yaml", bad_content)
        clean_rc, clean_data, clean_output = run_kubeconform(
            binary, clean.parent, schema, version, cache, fallback_schemas=fallback_schemas
        )
        bad_rc, bad_data, bad_output = run_kubeconform(
            binary, bad.parent, schema, version, cache, fallback_schemas=fallback_schemas
        )
        print_output(f"{name} clean fixture", clean_output)
        print_output(f"{name} known-bad fixture", bad_output)
        clean_summary = clean_data.get("summary", {})
        bad_summary = bad_data.get("summary", {})
        passed = (
            valid_kubeconform_report(clean_data)
            and valid_kubeconform_report(bad_data)
            and clean_rc == 0
            and clean_summary.get("valid", 0) == 1
            and clean_summary.get("invalid", 0) == 0
            and clean_summary.get("errors", 0) == 0
            and bad_rc != 0
            and bad_summary.get("invalid", 0) >= 1
            and bad_summary.get("errors", 0) == 0
        )
        report.add(
            f"{name} fixtures",
            "clean" if passed else "incomplete",
            "clean resource accepted and known-bad field rejected" if passed else "fixture expectations were not met",
            time.monotonic() - started,
        )
        return passed
    except Exception as error:
        report.add(f"{name} fixtures", "incomplete", str(error), time.monotonic() - started)
        return False


def check_handoff_fixture(binary: Path, fixture_root: Path, cache: Path, report: Report) -> bool:
    started = time.monotonic()
    name = "Kubeconform Kubernetes-to-OpenShift handoff"
    try:
        fixture = write_fixture(
            fixture_root,
            "handoff.yaml",
            CLEAN_FIXTURE + "---\n" + OPENSHIFT_ROUTE_FIXTURE,
        )
        code, data, output = run_kubeconform(
            binary,
            fixture.parent,
            KUBERNETES_SCHEMA,
            "1.30.0",
            cache,
            KUBERNETES_HANDOFF_GVKS,
        )
        print_output(f"{name} fixture", output)
        resources = result_resources(data)
        handoffs = {
            (item.get("version"), item.get("kind"))
            for item in resources
            if item.get("status") == "statusSkipped"
        }
        summary = data.get("summary", {})
        passed = (
            code == 0
            and valid_kubeconform_report(data)
            and summary.get("valid") == 1
            and summary.get("invalid") == 0
            and summary.get("errors") == 0
            and summary.get("skipped") == 1
            and handoffs == {("route.openshift.io/v1", "Route")}
        )
        report.add(
            name,
            "clean" if passed else "incomplete",
            "core ConfigMap validated and only route.openshift.io/v1/Route handed to OpenShift"
            if passed else "fixture did not prove exact API group/version/kind handoff",
            time.monotonic() - started,
        )
        return passed
    except Exception as error:
        report.add(name, "incomplete", str(error), time.monotonic() - started)
        return False


def fixture_checks(tools: dict[str, Path | str | None], scratch: Path, schema_cache: Path, report: Report) -> dict[str, bool]:
    fixtures = scratch / "fixtures"
    statuses: dict[str, bool] = {}

    kubeconform = tools.get("kubeconform")
    openshift_schema = tools.get("openshift_schema")
    if isinstance(kubeconform, Path):
        statuses["Kubeconform Kubernetes"] = check_schema_fixture(
            "Kubeconform Kubernetes",
            kubeconform,
            fixtures / "kubernetes",
            CLEAN_FIXTURE,
            BAD_SCHEMA_FIXTURE,
            KUBERNETES_SCHEMA,
            "1.30.0",
            schema_cache,
            report,
        )
        statuses["Kubeconform Kubernetes-to-OpenShift handoff"] = check_handoff_fixture(
            kubeconform, fixtures / "handoff", schema_cache, report
        )
        if isinstance(openshift_schema, Path):
            openshift_template = openshift_schema_template(openshift_schema)
            statuses["Kubeconform OpenShift"] = check_schema_fixture(
                "Kubeconform OpenShift",
                kubeconform,
                fixtures / "openshift",
                OPENSHIFT_ROUTE_FIXTURE,
                BAD_OPENSHIFT_ROUTE_FIXTURE,
                openshift_template,
                "4.17.0",
                schema_cache,
                report,
                fallback_schemas=(OPENSHIFT_KUBERNETES_FALLBACK_SCHEMA,),
            )
            statuses["Kubeconform OpenShift Kubernetes fallback"] = check_schema_fixture(
                "Kubeconform OpenShift Kubernetes fallback",
                kubeconform,
                fixtures / "openshift-kubernetes-fallback",
                CLEAN_FIXTURE,
                BAD_CONFIGMAP_FIXTURE,
                openshift_template,
                "4.17.0",
                schema_cache,
                report,
                fallback_schemas=(OPENSHIFT_KUBERNETES_FALLBACK_SCHEMA,),
            )
        else:
            for scanner in ("Kubeconform OpenShift", "Kubeconform OpenShift Kubernetes fallback"):
                statuses[scanner] = False
                report.add(f"{scanner} fixtures", "incomplete", "digest-pinned OpenShift schemas are unavailable")
        statuses["Kubeconform CRD"] = check_schema_fixture(
            "Kubeconform CRD",
            kubeconform,
            fixtures / "crd",
            CRD_SERVICE_MONITOR_FIXTURE,
            BAD_CRD_SERVICE_MONITOR_FIXTURE,
            KUBERNETES_SCHEMA,
            "1.30.0",
            schema_cache,
            report,
        )
    else:
        for scanner in (
            "Kubeconform Kubernetes",
            "Kubeconform Kubernetes-to-OpenShift handoff",
            "Kubeconform CRD",
            "Kubeconform OpenShift",
            "Kubeconform OpenShift Kubernetes fallback",
        ):
            statuses[scanner] = False
            report.add(f"{scanner} fixtures", "incomplete", "pinned kubeconform binary is unavailable")

    bad_workload = write_fixture(fixtures / "bad-workload", "pod.yaml", BAD_WORKLOAD_FIXTURE)
    clean_workload = write_fixture(fixtures / "clean-workload", "configmap.yaml", CLEAN_FIXTURE)

    kube_linter = tools.get("kube-linter")
    if isinstance(kube_linter, Path):
        started = time.monotonic()
        try:
            clean_result = run_command(
                [str(kube_linter), "lint", "--fail-on-invalid-resource", str(clean_workload.parent)],
                timeout=120,
            )
            bad_result = run_command(
                [str(kube_linter), "lint", "--fail-on-invalid-resource", str(bad_workload.parent)],
                timeout=120,
            )
            invalid_workload = write_fixture(
                fixtures / "kube-linter-invalid",
                "manifest.yaml",
                BAD_WORKLOAD_FIXTURE + "  nodeSelector: 123\n",
            )
            invalid_result = run_command(
                [str(kube_linter), "lint", "--fail-on-invalid-resource", str(invalid_workload.parent)],
                timeout=120,
            )
            print_output("KubeLinter clean fixture", clean_result.stdout)
            print_output("KubeLinter known-bad fixture", bad_result.stdout)
            print_output("KubeLinter invalid-resource fixture", invalid_result.stdout)
            rule_fixture_passed = (
                clean_result.returncode == 0
                and kube_linter_finding_count(clean_result.stdout) == 0
                and not kube_linter_rejection_messages(clean_result.stdout)
                and bad_result.returncode != 0
                and (kube_linter_finding_count(bad_result.stdout) or 0) > 0
                and not kube_linter_rejection_messages(bad_result.stdout)
            )
            invalid_fixture_passed = (
                invalid_result.returncode != 0 and bool(kube_linter_rejection_messages(invalid_result.stdout))
            )
            passed = rule_fixture_passed and invalid_fixture_passed
            statuses["kube-linter"] = passed
            report.add(
                "KubeLinter fixtures",
                "clean" if rule_fixture_passed else "incomplete",
                "clean manifest accepted and known-bad Pod findings reported" if rule_fixture_passed
                else "policy fixture expectations were not met",
                time.monotonic() - started,
            )
            report.add(
                "KubeLinter invalid-resource fixture",
                "clean" if invalid_fixture_passed else "incomplete",
                "invalid Kubernetes object produced a load failure" if invalid_fixture_passed
                else "invalid Kubernetes object did not produce a load failure",
                time.monotonic() - started,
            )
        except Exception as error:
            statuses["kube-linter"] = False
            report.add("KubeLinter fixtures", "incomplete", str(error), time.monotonic() - started)
    else:
        statuses["kube-linter"] = False
        report.add("KubeLinter fixtures", "incomplete", "pinned KubeLinter binary is unavailable")

    engine = tools.get("checkov_engine")
    if isinstance(engine, str):
        started = time.monotonic()
        try:
            clean_rc, clean_data, clean_coverage, clean_skips = run_checkov(engine, clean_workload.parent)
            deployment = write_fixture(
                fixtures / "checkov-deployment", "deployment.yaml",
                BAD_SCHEMA_FIXTURE.replace("not-an-integer", "1"),
            )
            bad_rc, bad_data, bad_coverage, bad_skips = run_checkov(engine, deployment.parent)
            mixed = write_fixture(
                fixtures / "checkov-mixed", "configmaps.yaml",
                CLEAN_FIXTURE + "---\n" + CLEAN_FIXTURE.replace("advisory-clean-fixture", "'invalid#name'"),
            )
            write_fixture(mixed.parent, "rejected.yaml", "apiVersion: v1\nkind: ConfigMap\nmetadata: [\n")
            _, mixed_data, mixed_coverage, _ = run_checkov(engine, mixed.parent)
            generated = write_fixture(
                fixtures / "checkov-generated-name", "generated-configmap.yaml",
                "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  generateName: advisory-generated-fixture-\n",
            )
            generated_rc, generated_data, generated_coverage, generated_skips = run_checkov(engine, generated.parent)
            print_output("Checkov clean fixture", json.dumps(clean_data.get("summary", {}), indent=2))
            print_output("Checkov Deployment findings fixture", json.dumps(bad_data.get("summary", {}), indent=2))
            for finding in checkov_failures(bad_data):
                print(f"Checkov Deployment fixture: {finding['check_id']} ({finding['resource']})")
            print_output("Checkov mixed-input coverage fixture", json.dumps(mixed_coverage, indent=2))
            print_output("Checkov graph-dropped input fixture", json.dumps(generated_coverage, indent=2))
            print_output("Checkov graph-dropped input report", json.dumps(generated_data.get("summary", {}), indent=2))
            clean_failed = checkov_failures(clean_data)
            bad_failed = checkov_failures(bad_data)
            generated_incomplete = (
                generated_rc == 0
                and not generated_skips
                and (
                    not valid_checkov_report(generated_data)
                    or generated_data["summary"]["resource_count"] == 0
                )
                and generated_coverage["expected"] == generated_coverage["matched"] == 1
                and generated_coverage["graph_expected"] == 1
                and generated_coverage["graph_matched"] == 0
                and len(generated_coverage["graph_missing"]) == 1
                and not checkov_failures(generated_data)
                and not complete_checkov_coverage(generated_coverage)
            )
            passed = (
                clean_rc == 0
                and bad_rc == 1
                and valid_checkov_report(clean_data)
                and valid_checkov_report(bad_data)
                and not (clean_skips or bad_skips)
                and all(data["summary"]["parsing_errors"] == 0 for data in (clean_data, bad_data))
                and all(complete_checkov_coverage(item) for item in (clean_coverage, bad_coverage))
                and all(
                    coverage["graph_resource_count"] == data["summary"]["resource_count"]
                    for coverage, data in ((clean_coverage, clean_data), (bad_coverage, bad_data))
                )
                and bad_data["summary"]["resource_count"] > bad_coverage["matched"] == 1
                and valid_checkov_report(mixed_data)
                and mixed_coverage["matched"] == 1
                and len(mixed_coverage["missing"]) == 1
                and bool(mixed_coverage["rejected"])
                and not complete_checkov_coverage(mixed_coverage)
                and generated_incomplete
                and not clean_failed
                and bool(bad_failed)
            )
            statuses["checkov"] = passed
            report.add(
                "Checkov fixtures",
                "clean" if passed else "incomplete",
                "clean manifest and Deployment roots matched; mixed and graph-dropped inputs were incomplete"
                if passed else "fixture expectations were not met",
                time.monotonic() - started,
            )
            report.add(
                "Checkov graph-dropped input fixture",
                "clean" if generated_incomplete else "incomplete",
                "loader-accepted generateName ConfigMap was dropped from the graph and correctly marked incomplete"
                if generated_incomplete else "loader-accepted generateName ConfigMap was not reported incomplete",
                time.monotonic() - started,
            )
        except Exception as error:
            statuses["checkov"] = False
            report.add("Checkov fixtures", "incomplete", str(error), time.monotonic() - started)
    else:
        statuses["checkov"] = False
        report.add("Checkov fixtures", "incomplete", "pinned Checkov container engine is unavailable")
    return statuses


def render_chart(helm: str, chart: Path, name: str, destination: Path, values: Path | None = None) -> bool:
    command = [helm, "template", name, str(chart)]
    if values:
        command.extend(["--values", str(values)])
    process = run_command(command, cwd=ROOT, timeout=300)
    if process.returncode:
        print_output(f"helm template {name} failed", process.stdout)
        return False
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(process.stdout, encoding="utf-8")
    print(f"Rendered {name} to {destination.relative_to(destination.parents[2]) if len(destination.parents) > 2 else destination}")
    return bool(process.stdout.strip())


def render_installer(helm: str, manifest_root: Path, report: Report) -> bool:
    successful = True
    ci_values = INSTALLER / "charts/osac/ci"
    for value_file in sorted(ci_values.glob("*-values.yaml")):
        name = f"installer-ci-{value_file.stem.removesuffix('-values')}"
        ok = render_chart(
            helm, INSTALLER / "charts/osac", "osac", manifest_root / "installer" / f"{name}.yaml", value_file
        )
        successful = successful and ok

    def render_profile(
        profile: str, stem: str, values: list[str], sets: list[tuple[str, str]]
    ) -> bool:
        command = [helm, "template", stem, "charts/osac", *values]
        for flag, item in sets:
            command.extend([flag, item])
        process = run_command(command, cwd=INSTALLER, timeout=600)
        if process.returncode:
            print_output(f"helm template installer profile {profile} ({stem}) failed", process.stdout)
            return False
        target = manifest_root / "installer" / f"profile-{profile}-{stem}.yaml"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(process.stdout, encoding="utf-8")
        return bool(process.stdout.strip())

    def base_profile(profile: str) -> str:
        return "bmaas-ci" if profile == "bmaas-netbox-ci" else ""

    for directory in sorted(path for path in (INSTALLER / "values").glob("*/") if path.is_dir()):
        profile = directory.name
        base = base_profile(profile)
        infra_values: list[str] = []
        instance_values: list[str] = []
        if base:
            infra_values.extend(["--values", f"values/{base}/infra.yaml"])
            instance_values.extend(["--values", f"values/{base}/instance.yaml"])
        if (directory / "infra.yaml").is_file():
            infra_values.extend(["--values", f"values/{profile}/infra.yaml"])
            for stem, chart in (("osac-deps", "charts/osac-deps"), ("osac-infra", "charts/osac-infra")):
                command = [helm, "template", stem, chart, *infra_values]
                process = run_command(command, cwd=INSTALLER, timeout=600)
                if process.returncode or not process.stdout.strip():
                    successful = False
                    print_output(f"helm template installer profile {profile} ({stem}) failed", process.stdout)
                else:
                    target = manifest_root / "installer" / f"profile-{profile}-{stem}.yaml"
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(process.stdout, encoding="utf-8")
        if (directory / "instance.yaml").is_file():
            instance_values.extend(["--values", f"values/{profile}/instance.yaml"])
            sets: list[tuple[str, str]] = [
                ("--set", "service.externalHostname=fulfillment-api.example.com"),
                ("--set", "service.internalHostname=fulfillment-internal-api.example.com"),
                ("--set", "global.clusterDomain=example.com"),
                ("--set-string", "global.osacDeploymentId=ci/osac"),
                ("--set", "ui.auth.oidcIssuerURL=https://keycloak-keycloak.example.com/realms/osac"),
            ]
            if profile == "bmaas-netbox-ci":
                sets.append(("--set", "bmf.netbox.tokenValue=ci-render-placeholder"))
            if profile in {"caas-ci", "full-ci"}:
                sets.extend([
                    ("--set", "aap.instanceGroups.clusterFulfillment.config.EXTERNAL_ACCESS_BASE_DOMAIN=example.com"),
                    ("--set", "aap.instanceGroups.clusterFulfillment.config.HOSTED_CLUSTER_BASE_DOMAIN=example.com"),
                ])
            if not render_profile(profile, "osac", instance_values, sets):
                successful = False
    return successful


def report_kubeconform(
    name: str,
    binary: Path,
    manifests: Path,
    schema: str,
    version: str,
    cache: Path,
    report: Report,
    handoff_gvks: tuple[str, ...] = (),
    fallback_schemas: tuple[str, ...] = (),
    inputs_complete: bool = True,
    fixture_verified: bool = True,
) -> None:
    started = time.monotonic()
    try:
        code, data, output = run_kubeconform(
            binary,
            manifests,
            schema,
            version,
            cache,
            handoff_gvks,
            fallback_schemas,
        )
        summary = data.get("summary", {})
        resources = result_resources(data)
        files, input_objects = count_manifest_objects(manifests)
        invalid = summary.get("invalid", 0)
        errors = summary.get("errors", 0)
        skipped = summary.get("skipped", 0)
        expected_skipped = [
            item for item in resources
            if item.get("status") == "statusSkipped"
            and (item.get("version"), item.get("kind")) in KUBERNETES_HANDOFF_RESOURCES
        ] if name.endswith("Kubernetes 1.30") else []
        unexpected_skips = skipped != len(expected_skipped)
        by_file: Counter[str] = Counter()
        for item in resources:
            if item.get("status") in {"statusInvalid", "statusError"}:
                by_file[relative_path(str(item.get("filename", "unknown")), manifests)] += 1
        visible_data = dict(data)
        visible_data["resources"] = [item for item in resources if item.get("status") != "statusValid"]
        print_output(f"{name} findings", json.dumps(visible_data, indent=2))
        print(f"{name}: input coverage: {input_objects} Kubernetes object(s) in {files} file(s)")
        for filename, count in sorted(by_file.items()):
            print(f"{name}: {filename}: {count} invalid/error resource(s)")
        for item in expected_skipped:
            print(
                f"{name}: explicitly handed {item.get('version')}/{item.get('kind')} "
                "to the OpenShift 4.17 schema pass"
            )
        if not valid_kubeconform_report(data):
            state = "incomplete"
            detail = (
                "Kubeconform output was empty, malformed, or inconsistent with its summary"
            )
        elif len(resources) != input_objects:
            state = "incomplete"
            detail = (
                f"Kubeconform reported {len(resources)} resource(s) for {input_objects} input object(s) "
                f"across {files} file(s); object coverage does not match"
            )
        elif errors or unexpected_skips or (code and not invalid):
            state = "incomplete"
            detail = (
                f"{summary['valid']} valid, {invalid} invalid, {errors} errors, {skipped} skipped "
                f"({len(expected_skipped)} exact OpenShift handoff(s)); inspect schemas and tool logs"
            )
        elif invalid:
            state = "findings"
            detail = (
                f"{summary['valid']} valid, {invalid} invalid resource(s), "
                f"{errors} errors, {len(expected_skipped)} OpenShift resource(s) handed off"
            )
        else:
            state = "clean"
            detail = (
                f"{summary['valid']} valid, 0 invalid, 0 errors; "
                f"{len(expected_skipped)} OpenShift resource(s) explicitly handed to the OCP pass"
            )
        if not inputs_complete or not fixture_verified:
            reasons = []
            if not inputs_complete:
                reasons.append("one or more expected Helm renders are missing")
            if not fixture_verified:
                reasons.append("one or more Kubeconform fixtures did not verify behavior")
            state = "incomplete"
            detail = f"PARTIAL/UNVERIFIED; underlying result: {detail}; " + "; ".join(reasons)
        report.add(name, state, detail, time.monotonic() - started)
    except Exception as error:
        report.add(name, "incomplete", str(error), time.monotonic() - started)


def report_kube_linter(
    binary: Path,
    manifests: Path,
    report: Report,
    inputs_complete: bool,
    fixture_verified: bool,
) -> None:
    started = time.monotonic()
    try:
        process = run_command(
            [str(binary), "lint", "--fail-on-invalid-resource", str(manifests)], timeout=900
        )
        print_output("KubeLinter findings", process.stdout)
        rules, files = finding_breakdown(process.stdout, manifests)
        input_files, input_objects = count_manifest_objects(manifests)
        for check, count in sorted(rules.items()):
            print(f"KubeLinter rule {check}: {count}")
        for filename, count in sorted(files.items()):
            print(f"KubeLinter file {filename}: {count}")
        count = kube_linter_finding_count(process.stdout)
        rejection_messages = kube_linter_rejection_messages(process.stdout)
        for message in rejection_messages:
            print(f"KubeLinter rejected/parse diagnostic: {message}")
        print(f"KubeLinter: input coverage: {input_objects} Kubernetes object(s) in {input_files} file(s)")
        if not input_files or not input_objects:
            state = "incomplete"
            detail = "no rendered Kubernetes objects were supplied to KubeLinter"
        elif rejection_messages:
            state = "incomplete"
            detail = f"{len(rejection_messages)} load/rejection diagnostic(s) for {input_objects} input object(s)"
        elif count is None:
            state = "incomplete"
            detail = f"KubeLinter exited {process.returncode} without a recognized findings summary"
        elif process.returncode != (1 if count else 0):
            state = "incomplete"
            detail = f"KubeLinter exited {process.returncode} after reporting {count} lint finding(s)"
        else:
            state = "findings" if count else "clean"
            detail = f"{count} finding(s) in {input_objects} input object(s) across {input_files} file(s)"
        if not inputs_complete or not fixture_verified:
            state = "incomplete"
            detail = f"PARTIAL/UNVERIFIED; observed result: {detail}; " + (
                "one or more expected component renders are missing" if not inputs_complete
                else "the KubeLinter known-bad fixture did not verify rule detection"
            )
        report.add("KubeLinter", state, detail, time.monotonic() - started)
    except Exception as error:
        report.add("KubeLinter", "incomplete", str(error), time.monotonic() - started)


def report_checkov(
    engine: str,
    manifests: Path,
    report: Report,
    inputs_complete: bool,
    fixture_verified: bool,
) -> None:
    started = time.monotonic()
    try:
        code, data, coverage, loader_skips = run_checkov(engine, manifests)
        failures = checkov_failures(data)
        print(f"--- Checkov findings ({len(failures)}) ---")
        for item in failures:
            filename = relative_path(str(item.get("file_path", "unknown")), manifests)
            print(
                f"Checkov: {filename}: {item.get('check_id', 'unknown')}: "
                f"{item.get('check_name', 'unnamed check')} ({item.get('resource', 'unknown resource')})"
            )
        checks = Counter(str(item.get("check_id", "unknown")) for item in failures)
        files = Counter(relative_path(str(item.get("file_path", "unknown")), manifests) for item in failures)
        for check, count in sorted(checks.items()):
            print(f"Checkov rule {check}: {count}")
        for filename, count in sorted(files.items()):
            print(f"Checkov file {filename}: {count}")
        print_output("Checkov original manifest coverage", json.dumps(coverage, indent=2))
        state = "incomplete"
        if not valid_checkov_report(data):
            detail = "Checkov did not produce a consistent Kubernetes results and coverage report"
        else:
            parsing_errors = data["results"]["parsing_errors"]
            for error in parsing_errors:
                print(f"Checkov parsing error: {error}")
            detail = (
                f"{len(failures)} finding(s) across {len(files)} file(s); "
                f"{coverage['matched']} of {coverage['expected']} readable input manifest(s) matched; "
                f"{coverage['graph_matched']} of {coverage['graph_expected']} source resource(s) survived "
                "Checkov graph filtering; "
                f"{data['summary']['resource_count']} graph resource(s) in Checkov's report "
                f"and {coverage['graph_resource_count']} in the coverage graph; "
                f"{len(coverage['missing'])} missing, {len(coverage['unexpected'])} unexpected, "
                f"{len(coverage['rejected'])} rejected input file(s), "
                f"{len(coverage['graph_missing'])} missing after graph filtering, "
                f"{len(coverage['unsupported'])} unsupported input(s); "
                f"{len(parsing_errors)} parsing error(s), {len(loader_skips)} Kubernetes loader skip warning(s)"
            )
            if (
                complete_checkov_coverage(coverage)
                and coverage["graph_resource_count"] == data["summary"]["resource_count"]
                and not (parsing_errors or loader_skips)
            ):
                if code == (1 if failures else 0):
                    state = "findings" if failures else "clean"
                else:
                    detail += f"; unexpected exit status {code}"
            elif coverage["graph_resource_count"] != data["summary"]["resource_count"]:
                detail += "; Checkov report resource count did not match graph coverage"
        if not inputs_complete or not fixture_verified:
            state = "incomplete"
            detail = f"PARTIAL/UNVERIFIED; observed result: {detail}; " + (
                "one or more expected component renders are missing" if not inputs_complete
                else "the Checkov known-bad fixture did not verify policy detection"
            )
        report.add("Checkov comparator", state, detail, time.monotonic() - started)
    except Exception as error:
        report.add("Checkov comparator", "incomplete", str(error), time.monotonic() - started)


def render_and_scan(
    tools: dict[str, Path | str | None],
    scratch: Path,
    report: Report,
    fixture_status: dict[str, bool],
) -> None:
    helm = shutil.which("helm")
    manifests = scratch / "rendered"
    component_manifests = manifests / "components"
    renders_ok = True
    component_renders_ok = True

    if not helm:
        report.add("Helm render", "incomplete", "Helm is not available on PATH")
        return

    started = time.monotonic()
    ui_chart = ROOT / "osac-ui/charts/ui"
    ui_values = ROOT / "tools/fixtures/osac-ui-chart-ci-values.yaml"
    lint = run_command([helm, "lint", str(ui_chart), "--values", str(ui_values)], cwd=ROOT, timeout=300)
    print_output("direct osac-ui chart lint", lint.stdout)
    if lint.returncode:
        summary = re.search(r"\d+\s+chart\(s\) linted,\s*(\d+)\s+chart\(s\) failed", lint.stdout)
        if summary and int(summary.group(1)) > 0:
            state = "findings"
            detail = f"helm lint reported {summary.group(1)} failed chart(s); see logs"
        else:
            state = "incomplete"
            detail = f"helm lint exited {lint.returncode} without a chart findings summary; see logs"
        report.add("Direct osac-ui chart lint", state, detail, time.monotonic() - started)
    else:
        report.add("Direct osac-ui chart lint", "clean", "helm lint passed", time.monotonic() - started)
    ui_rendered = render_chart(
        helm, ui_chart, "osac-ui", component_manifests / "osac-ui-ui.yaml", ui_values
    )
    report.add(
        "Render osac-ui/charts/ui",
        "clean" if ui_rendered else "incomplete",
        "rendered with tools/fixtures/osac-ui-chart-ci-values.yaml, also used by helm lint" if ui_rendered
        else "helm template failed or produced no resources",
        time.monotonic() - started,
    )
    renders_ok = renders_ok and ui_rendered
    component_renders_ok = component_renders_ok and ui_rendered

    for component, chart, values_filename in COMPONENT_CHARTS:
        chart_dir = ROOT / component / "charts" / chart
        values = chart_dir / values_filename if values_filename else None
        slug = f"{component.replace('/', '-')}-{chart}"
        if not render_chart(helm, chart_dir, slug, component_manifests / f"{slug}.yaml", values):
            renders_ok = False
            component_renders_ok = False
            report.add(f"Render {component}/{chart}", "incomplete", "helm template failed or produced no resources")

    installer_ok = render_installer(helm, manifests, report)
    renders_ok = renders_ok and installer_ok
    component_count = sum(1 for path in component_manifests.rglob("*.yaml") if path.is_file())
    installer_count = sum(1 for path in (manifests / "installer").rglob("*.yaml") if path.is_file())
    component_files, component_objects = count_manifest_objects(component_manifests)
    all_files, all_objects = count_manifest_objects(manifests)
    report.add(
        "Helm render set",
        "clean" if renders_ok else "incomplete",
        f"{component_count} component/UI and {installer_count} installer render file(s); "
        f"{component_objects} component/UI and {all_objects} total Kubernetes object(s) "
        f"in {component_files} and {all_files} file(s)",
        time.monotonic() - started,
    )

    base_schema_fixtures_verified = all(
        fixture_status.get(name, False)
        for name in (
            "Kubeconform Kubernetes",
            "Kubeconform Kubernetes-to-OpenShift handoff",
            "Kubeconform CRD",
        )
    )
    openshift_fixtures_verified = base_schema_fixtures_verified and all(
        fixture_status.get(name, False)
        for name in (
            "Kubeconform OpenShift",
            "Kubeconform OpenShift Kubernetes fallback",
        )
    )
    schema_cache = scratch / "schema-cache"
    kubeconform = tools.get("kubeconform")
    openshift_schema = tools.get("openshift_schema")
    if isinstance(kubeconform, Path) and any(manifests.rglob("*.yaml")):
        report_kubeconform(
            "Kubeconform Kubernetes 1.30",
            kubeconform,
            manifests,
            KUBERNETES_SCHEMA,
            "1.30.0",
            schema_cache,
            report,
            KUBERNETES_HANDOFF_GVKS,
            inputs_complete=renders_ok,
            fixture_verified=base_schema_fixtures_verified,
        )
        if isinstance(openshift_schema, Path):
            report_kubeconform(
                "Kubeconform OpenShift 4.17",
                kubeconform,
                manifests,
                openshift_schema_template(openshift_schema),
                "4.17.0",
                schema_cache,
                report,
                fallback_schemas=(OPENSHIFT_KUBERNETES_FALLBACK_SCHEMA,),
                inputs_complete=renders_ok,
                fixture_verified=openshift_fixtures_verified,
            )
        else:
            report.add("Kubeconform OpenShift 4.17", "incomplete", "digest-pinned OpenShift schemas are unavailable")
    else:
        report.add("Kubeconform", "incomplete", "pinned kubeconform is unavailable or no Helm renders were produced")

    kube_linter = tools.get("kube-linter")
    if isinstance(kube_linter, Path) and any(component_manifests.rglob("*.yaml")):
        report_kube_linter(
            kube_linter,
            component_manifests,
            report,
            component_renders_ok,
            fixture_status.get("kube-linter", False),
        )
    else:
        report.add("KubeLinter", "incomplete", "pinned KubeLinter is unavailable or no component renders were produced")

    engine = tools.get("checkov_engine")
    if isinstance(engine, str) and any(component_manifests.rglob("*.yaml")):
        report_checkov(
            engine,
            component_manifests,
            report,
            component_renders_ok,
            fixture_status.get("checkov", False),
        )
    else:
        report.add("Checkov comparator", "incomplete", "pinned Checkov image engine is unavailable or no component renders were produced")

    if not renders_ok:
        report.add("Rendered input completeness", "incomplete", "one or more chart renders were not produced; scanner results cover only generated files")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test-only", action="store_true", help="run clean and known-bad fixtures without rendering charts")
    args = parser.parse_args()

    runner_temp = Path(os.environ.get("RUNNER_TEMP", "/tmp"))
    cache = runner_temp / "osac-advisory-workload-checks"
    cache.mkdir(parents=True, exist_ok=True)
    summary_path = Path(os.environ["GITHUB_STEP_SUMMARY"]) if os.environ.get("GITHUB_STEP_SUMMARY") else None
    report = Report(summary_path)
    checkout_sha = os.environ.get("GITHUB_SHA", "")
    checkout_ref = os.environ.get("GITHUB_REF", "local")
    if not re.fullmatch(r"[0-9a-fA-F]{40}", checkout_sha):
        identity = run_command(["git", "rev-parse", "HEAD"], cwd=ROOT, timeout=30)
        checkout_sha = identity.stdout.strip() if identity.returncode == 0 else ""
    if re.fullmatch(r"[0-9a-fA-F]{40}", checkout_sha):
        report.add("Checkout identity", "clean", f"ref={checkout_ref}; sha={checkout_sha.lower()}")
    else:
        report.add("Checkout identity", "incomplete", "could not determine the full checkout SHA")
    tools = install_tools(cache, report)
    fixture_status = fixture_checks(tools, cache, cache / "schema-cache", report)
    if not args.self_test_only:
        render_and_scan(tools, cache / f"run-{int(time.time())}", report, fixture_status)
    for scanner, passed in fixture_status.items():
        if not passed:
            report.add(f"{scanner} fixture gate", "incomplete", "actual known-bad detection was not verified")
    report.write_summary()
    # Advisory runs must report status without changing the required CI result.
    return 0


if __name__ == "__main__":
    try:
        exit_code = main()
    except Exception as error:
        # This final guard ensures tool/setup exceptions remain visible and
        # report-only. The workflow also marks the invoking step continue-on-error.
        summary = Path(os.environ["GITHUB_STEP_SUMMARY"]) if os.environ.get("GITHUB_STEP_SUMMARY") else None
        report = Report(summary)
        report.add("Advisory workload runner", "incomplete", f"unexpected runner failure: {error}")
        report.write_summary()
        print(f"Advisory workload runner incomplete: {error}", file=sys.stderr)
        sys.exit(0)
    sys.exit(exit_code)
