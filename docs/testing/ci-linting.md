# Advisory CI quality checks

The `CI` workflow runs three repository-wide static checks in a parallel
advisory job during OSAC-8745 baseline cleanup. Findings appear in the logs and
job summary. Setup or scan errors appear as `INCOMPLETE`. The required `CI`
check can finish before this job.

## Scope and exclusions

| Check | Inputs | Configuration |
|---|---|---|
| ShellCheck | Tracked first-party shell files, including scripts with shell shebangs and installer/dev/test scripts | `--severity=warning`; findings below warning are omitted |
| actionlint | Every tracked `.yml` and `.yaml` workflow under `.github/workflows/` | Pinned ShellCheck is passed explicitly, so inline workflow shell is checked |
| Hadolint | Every tracked first-party file named `Containerfile` or `Containerfile.*`, including installer chart, dev, and test builds | Pinned release defaults; all reported levels are retained |

Vendored or generated inputs are excluded: `osac-aap/vendor/`,
`osac-aap/charts/`, and
`osac-aap/execution-environment/ansible-builder-scripts/`. Hadolint scans
first-party installer build files under `osac-installer/charts/`; the root
`.pre-commit-config.yaml` exclusion keeps chart sources out of general hooks
while allowing `Containerfile` and `Containerfile.*` paths through. There are
no linter suppressions or rule allowlists in this advisory setup.

## Pins and local commands

`tools/advisory-linters.py` uses Python 3 and Git. Its first run needs network
access to download the Linux x86_64 release assets. It verifies the pinned
SHA-256 digests, verifies extracted binary digests, and checks each tool's
reported version. Binaries are cached under
`${RUNNER_TEMP:-/tmp}/osac-advisory-linters`.

| Tool | Pinned release asset | Release asset SHA-256 |
|---|---|---|
| ShellCheck `0.11.0` | [Linux x86_64 tarball](https://github.com/koalaman/shellcheck/releases/download/v0.11.0/shellcheck-v0.11.0.linux.x86_64.tar.xz) | `8c3be12b05d5c177a04c29e3c78ce89ac86f1595681cab149b65b97c4e227198` |
| actionlint `1.7.12` | [Linux amd64 tarball](https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz) | `8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8` |
| Hadolint `2.16.1` | [Linux x86_64 binary](https://github.com/hadolint/hadolint/releases/download/v2.16.1/hadolint-Linux-x86_64) | `a61d39d96e6567f80066a978f37374116392ebae7024f1e09130eb1c96402244` |

From the repository root on Linux x86_64, run the same command used by CI:

```bash
python3 tools/advisory-linters.py
```

The runner first checks clean and known-bad temporary fixtures, then scans all
tracked inputs in scope. To run only the fixture checks:

```bash
python3 tools/advisory-linters.py --self-test-only
```

The runner returns zero for findings and a nonzero exit status for setup,
fixture, or scan failures. CI allows eight minutes for the runner and reports
failures and timeouts as `INCOMPLETE`.

## Initial baseline

Captured from `origin/main` at
`488497630407d356479f0dfe26b444436ea04b09` on 2026-12-17, using the pins above
on Linux x86_64. Durations measure the scans only, excluding downloads and
fixture checks.

| Tool | Inputs | Findings | Files with findings | Scan time |
|---|---:|---:|---:|---:|
| ShellCheck | 107 | 33 | 21 | 19.949s |
| actionlint | 68 | 52 | 7 | 5.680s |
| Hadolint | 17 | 43 | 16 | 0.450s |

The ShellCheck rerun found 33 findings in 21 files; Jira's initial estimate was
28 findings in 16 files. This document records the fresh scan at the SHA above.
The per-finding output remains available in CI logs, and every run reports its
own counts and timing.

### ShellCheck baseline breakdown

By rule:

| Rule | Findings |
|---|---:|
| SC1007 | 8 |
| SC1090 | 1 |
| SC2034 | 13 |
| SC2088 | 1 |
| SC2128 | 2 |
| SC2148 | 1 |
| SC2155 | 2 |
| SC2164 | 1 |
| SC2174 | 1 |
| SC2178 | 1 |
| SC2188 | 2 |

By file:

| File | Findings |
|---|---:|
| `osac-aap/tests/integration/release_manifest_urls.sh` | 4 |
| `osac-aap/tests/integration/run_tests.sh` | 1 |
| `osac-aap/tests/integration/setup_test_env.sh` | 1 |
| `osac-installer/charts/osac-devstack/files/configure-awx.sh` | 1 |
| `osac-installer/charts/osac-devstack/files/install-virt.sh` | 1 |
| `osac-installer/charts/osac-infra/files/hooks/ensure-mcp-exchange-secret.sh` | 1 |
| `osac-installer/scripts/dev-full/install-awx.sh` | 2 |
| `osac-installer/scripts/dev-full/install-virt-node-setup.sh` | 1 |
| `osac-installer/scripts/dev-full/install-virt.sh` | 1 |
| `osac-installer/scripts/dev-full/kind-load-image.sh` | 1 |
| `osac-installer/scripts/dev-full/kind-runtime.sh` | 2 |
| `osac-installer/scripts/nightly-charts.sh` | 1 |
| `osac-installer/scripts/oc.sh` | 1 |
| `osac-installer/scripts/test-bmf-handoff.sh` | 3 |
| `osac-installer/scripts/test-fulfillment-auth.sh` | 3 |
| `osac-installer/scripts/test-ingress-driver-offline.sh` | 1 |
| `osac-installer/scripts/test-input-validation.sh` | 3 |
| `tests/e2e/maas/test-demo-env-safety.sh` | 1 |
| `tools/common.sh` | 2 |
| `tools/my-dashboard.sh` | 1 |
| `tools/test/statusline-osac-ai-skills-smoke.sh` | 1 |

### actionlint baseline breakdown

By check kind:

| Kind | Findings |
|---|---:|
| action | 7 |
| expression | 1 |
| runner-label | 17 |
| shellcheck | 26 |
| syntax-check | 1 |

By file:

| File | Findings |
|---|---:|
| `.github/workflows/check-pull-request.yaml` | 1 |
| `.github/workflows/flake-report.yml` | 1 |
| `.github/workflows/graphify-brain-refresh.yaml` | 1 |
| `.github/workflows/osac-build-and-publish.yaml` | 35 |
| `.github/workflows/osac-promote-to-prod.yaml` | 6 |
| `.github/workflows/publish-image.yaml` | 1 |
| `.github/workflows/tests.yml` | 7 |

### Hadolint baseline breakdown

By rule:

| Rule | Findings |
|---|---:|
| DL3002 | 4 |
| DL3003 | 13 |
| DL3007 | 4 |
| DL3008 | 2 |
| DL3015 | 1 |
| DL3040 | 1 |
| DL3041 | 5 |
| DL3045 | 1 |
| DL3059 | 6 |
| DL3062 | 1 |
| DL4006 | 3 |
| SC2016 | 1 |
| SC3014 | 1 |

By file:

| File | Findings |
|---|---:|
| `bare-metal-fulfillment-operator/Containerfile` | 1 |
| `fulfillment-service/Containerfile` | 3 |
| `osac-aap/Containerfile` | 11 |
| `osac-csi-driver/Containerfile` | 1 |
| `osac-installer/charts/osac-devstack/Containerfile.cli-tools` | 3 |
| `osac-installer/scripts/dev-full/Containerfile.arm64-cli` | 3 |
| `osac-installer/scripts/dev-full/Containerfile.fedora-arm64` | 2 |
| `osac-installer/scripts/dev-full/Containerfile.topolvm-lvmd` | 1 |
| `osac-metering/adapters/Containerfile.echo-adapter` | 2 |
| `osac-metering/adapters/Containerfile.m360-adapter` | 2 |
| `osac-metering/metering-service/Containerfile` | 2 |
| `osac-operator/Containerfile` | 1 |
| `osac-ui/Containerfile` | 3 |
| `osac-ui/apps/e2e-tests/container/Containerfile` | 4 |
| `tests/conformance/Containerfile` | 3 |
| `tests/integration/caas/Containerfile` | 1 |

## Helm schemas and workload scanners

The advisory Helm, public API, and CSI jobs run alongside the required jobs in
the `CI` workflow. The required `CI` result can finish while these three jobs
are still running. Changes to the Helm scanner or its UI values fixture select
the advisory Helm job. Installer chart and profile changes select both the
required Helm jobs and the advisory Helm job.

The runner directly lints and renders `osac-ui/charts/ui` with the shared
`tools/fixtures/osac-ui-chart-ci-values.yaml` fixture. It renders the
component chart set already used by the Helm matrix, plus the installer CI
values and environment profiles. Strict Kubeconform runs against both the
Kubernetes 1.30 schema set and OpenShift 4.17 schemas, with an additional
pinned CRD catalog. The Kubernetes pass explicitly hands
`route.openshift.io/v1/Route` and
`security.openshift.io/v1/SecurityContextConstraints` to the OpenShift pass.
Those OpenShift schemas are downloaded from the versioned community snapshot and
verified against checked-in SHA-256 digests. Standard resources use the
explicitly pinned Kubernetes 1.30 fallback, independent of the OpenShift
version argument. Every handoff is logged; unexpected skips, missing schemas,
or scan errors are `INCOMPLETE`. Empty YAML documents are excluded from the
resource totals. Fixtures cover Kubernetes validation, exact
group/version/kind handoff, the OpenShift Route schema, the Kubernetes fallback
from the OpenShift pass, and the CRD catalog.

KubeLinter and Checkov receive the same rendered first-party component chart
files, including the UI chart. The report lists input files and Kubernetes
object counts for each scanner. KubeLinter runs with
`--fail-on-invalid-resource`. A load failure makes the scan `INCOMPLETE` even
when it also reports policy findings. Checkov coverage matches the original
manifest identities against its loader output by file, API version, kind,
namespace, and name. It also builds the pinned Kubernetes graph and matches
source resource roots after graph filtering; nested Pod vertices from a
Deployment are counted separately. Loader-accepted resources dropped by the
graph builder, such as a resource with only `metadata.generateName`, make the
report `INCOMPLETE`. Missing manifests, parser errors, and loader skip warnings
also make the report `INCOMPLETE`. Fixtures cover a Deployment, a mix of
accepted and rejected inputs, and a loader-accepted resource dropped during
graph construction. Failed behavior fixtures or missing expected renders also
make the corresponding scan `INCOMPLETE`, even if the observed partial output
has zero findings. The default rule bundles remain advisory; there are no rule
allowlists or suppressions.

| Input or tool | Pin |
|---|---|
| Helm | `v3.22.0`, preserving the existing workflow pin |
| Kubernetes schemas | `yannh/kubernetes-json-schema` commit `9680ca44334f09af1a899226a45d7ec49946998c`; Kubernetes `1.30.0`; OpenShift fallback path `v1.30.0-standalone-strict` |
| OpenShift schemas | `openshiftjsonschema.dev` `v4.17.0-standalone-strict`; `route-route-v1.json` SHA-256 `0fc3a2b26268d6e9e9a9ef36823a15cb30b58f4cb9286232d20cb4c83b7d8f63`; `securitycontextconstraints-security-v1.json` SHA-256 `39b5b6babdd2294a7c5f5d657561b3c736e4d428c702fa75ca70dc9da3acc06b` |
| CRD schemas | `datreeio/CRDs-catalog` commit `d2e317b7e8745be8edec578f8fab731be1a4a345` |
| Kubernetes-to-OpenShift handoff | exact `route.openshift.io/v1/Route` and `security.openshift.io/v1/SecurityContextConstraints` GVKs are skipped only by the Kubernetes pass and checked by the OpenShift pass |
| Kubeconform | `0.8.0`; Linux amd64 release SHA-256 `9bc2bffbf71f261128533edaf912153948b7ff238f9a531ae6d34466ec287883` |
| KubeLinter | `0.8.3`; Linux release SHA-256 `618d299a3e2839c8ca9d86fce0db617be0fba41f0fecbbbfb7fbf1c04299fae1` |
| Checkov | `3.4.14`; image `docker.io/bridgecrew/checkov@sha256:88a33c2e04916457842d798cba680a7e1aaaec265235a272e2308a68d94caaee` |

The OpenShift schemas are community-maintained and explicitly disclaim Red Hat
affiliation. This render corpus uses the two digest-pinned OpenShift schemas
listed above; standard resources use the pinned Kubernetes 1.30 snapshot. The
runner does not derive schemas from CRDs in this repository and does not parse
Kubernetes YAML embedded inside ConfigMaps. For example, the outer LVMS
ConfigMap is checked, but its embedded `LVMCluster` document is not. These are
scope limits, not silently skipped schemas.

On Linux x86_64, install Helm `v3.22.0`, Go/Make dependencies, and Docker or
Podman. Prepare the same installer dependencies as CI, then run the checker:

```bash
make -C osac-installer helm-deps helm-infra-deps
python3 tools/advisory-workload-checks.py
```

The command downloads and verifies Kubeconform, KubeLinter, and the digest-pinned
OpenShift schema files, and runs the pinned Checkov container. `--self-test-only`
runs clean and known-bad fixtures through each scanner without rendering
charts:

```bash
python3 tools/advisory-workload-checks.py --self-test-only
```

For protobuf compatibility, the advisory public API job runs
`buf breaking` v1.50.0 on the generated `proto/public` API against the event's
full base SHA (the pull request base or merge-group base). The job requires a
40-character SHA and extracts only the public module from that commit. It
compares temporary public-only workspaces using the dependency locks and
breaking rules from each side. The temporary configs omit lint settings and
the repository's local lint plugin. The clean and known-bad fixtures use the
same snapshot and comparison commands as CI. The fixture asserts the
`FIELD_SAME_TYPE` rule on the intentional field type change. If fixture
verification fails, the production comparison is `UNVERIFIED`, never reported
as clean. Each fixture command has a one-minute deadline, and the repository
comparison has a five-minute deadline within a 15-minute job. A comparison
timeout with verified fixtures is `INCOMPLETE`. From the repository root with
Buf v1.50.0, yq, and jq installed, run the same script with the pull request's
base SHA.

```bash
BASE_SHA="$(git rev-parse origin/main)" # use the pull request's base SHA to match CI
bash tools/advisory-buf-breaking.sh "${BASE_SHA}"
```

The CSI `make test` target uses the Go version from
`osac-csi-driver/go.mod` (currently `1.27.4`) and is included as a path-scoped
advisory entry beside the existing CSI Ginkgo suite:

```bash
make -C osac-csi-driver test
```

CI bounds that command to 90 minutes inside a 120-minute job. A command timeout
is reported as `INCOMPLETE`; manual and runner cancellation behavior still needs
merge-queue verification.

### Rendered workload baseline

No rendered-workload baseline is claimed yet. A run on this branch measures the
PR checkout, not a fresh `main` snapshot; record a main baseline only from an
explicitly identified main commit and include that SHA with the results. Each
run records its ref and full checkout SHA in the summary and logs. The job
summary and logs report counts, timings, per-file and per-rule findings, and
component/installer render coverage. Failed downloads, missing dependencies,
missing schemas, failed fixtures, or incomplete renders are labeled
`INCOMPLETE`, not `CLEAN`. KubeLinter and Checkov use the same component render
corpus and report its input file/object counts; their rule sets differ, so
finding totals are a pilot comparison rather than equivalent severity scores.
