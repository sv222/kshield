# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.3] - 2026-12-12

### Fixed

- `scan manifest -f <symlink to a directory>` finds the objects in the directory.
- `--out`, `--evidence` and `evidence keygen --out` create a missing parent directory.
- `kshield evidence -h`, `waivers -h`, `checks -h` and `profiles -h` print the usage and exit 0.
- `scripts/kind-test.sh` fails only when a `kshield-*` container disappears, not when a container of another user of the Docker host stops.
- A `go install` build reports its module version but the commit stays `none`: the Go module proxy gives no VCS data. Builds from a clone and the release archives show the commit. The 0.5.1 entry below said otherwise.

## [0.5.2] - 2026-12-12

### Fixed

- The README says that the quickstart and the RBAC files need a clone of the repository.
- A missing kubeconfig context now says which contexts the file has and to pass `--context`. `remediate --apply` from a cluster `scan.json` with another `--kubeconfig` needs `--context`.
- `scan manifest -f <dir>` skips Helm template files (a YAML syntax error in a file with `{{` markers) with one line on stderr that says to render them with `helm template`, instead of stopping with exit 2. A template named directly with `-f` still fails, and its error now says the same.

## [0.5.1] - 2026-12-12

### Fixed

- `go install github.com/sv222/kshield/cmd/kshield@v0.5.1` works again. The module no longer has a `replace` directive, which made `go install` refuse every release since v0.2.0. `k8s.io/kube-openapi` is pinned through `go.mod` by using `sigs.k8s.io/kustomize/api` and `kyaml` v0.21.2.
- `go install` builds report their module version in `kshield version`.
- `golang.org/x/net` v0.64.0 and the Go 1.27.5 toolchain fix the vulnerabilities GO-2026-7038, GO-2026-7049, GO-2026-7051 and GO-2026-7052 that `govulncheck` reports.

- `remediate` no longer writes outside `--out`. The name of the 6902 patch file came from the `kind`, `namespace` and `name` in the manifest, so a name like `x/../../../tmp/y` created `/tmp/y.yaml`. File names are now reduced to safe characters (a short hash keeps them distinct), and `Write` refuses any bundle path that is absolute or contains `..`, a backslash or a NUL.
- `scan manifest -f <dir>` skips files that are not Kubernetes objects (`kustomization.yaml`, `Chart.yaml`, `values*.yaml`, workflow files, JSON that is not an object) with one line each on stderr, instead of stopping with exit 2 on the first one. A syntax error and a file named directly with `-f` are still errors. Objects with `metadata.generateName` and no `name` are accepted; `remediate` leaves them out of the bundle and lists them in `MANUAL.md`.
- KS-WL-011 no longer reports FAIL for names such as `SECRET_NAME`, `TOKEN_URL` or `API_KEY_ENABLED`, for the values `true`, `false`, `yes`, `no`, `on` and `off`, or for a short number in a `TOKEN` variable (`MAX_TOKEN=4096`). `TOKENS` is now treated like `SECRETS` and `PASSWORDS`.
- `--skip-checks <id,...>` on `scan manifest` and `scan cluster` leaves checks out, reported as N/A and listed in the report. It is the way out for KS-RT-001 to KS-RT-003 and KS-NET-001 when another policy engine enforces the rule.
- `evidence verify` without `--pub-key` no longer prints `evidence: OK` for a signed pack. It prints `evidence: NOT VERIFIED` and exits 1; `--hashes-only` checks the file hashes only.
- The `KSHIELD_NOW` environment variable is removed. It moved the date used for waiver expiry, so it could bring an expired waiver back.
- `deploy/rbac/kshield-scan-no-secrets.yaml` is a scan role without `get` on `secrets`, and the README says what the default role grants and why.
- SARIF locations are relative to the current directory when the file is inside it.
- README: the sample header shows the version, KS-PRE-004 on Kind is UNKNOWN (not a pass or fail) and the SARIF limits are described.

### Added

- `kshield --version` as an alias of `kshield version`.
- Release archives get an SPDX SBOM, and `checksums.txt` gets a keyless cosign signature (`checksums.txt.sigstore.json`). The README has a section on how to verify a release.
- CI checks `go install` from outside the module directory.

## [0.5.0] - 2026-11-30

### Added

- Waivers. A waivers file (YAML, `version: 1`) records accepted risks: the check, an optional namespace, kind, name and container (with `*` and shell globs), a reason, an owner, a `created` date and an `expires` date at most 365 days after it, and an optional ticket. `--waivers <file>` works on `scan manifest` and `scan cluster`; without it, scan reads `.kshield-waivers.yaml` from the current directory when it exists and prints one line about it; `--no-waivers` turns that off. A FAIL or WARN finding that a valid waiver matches gets the status `WAIVED` and keeps its original status in the report; `WAIVED` does not count for `--fail-on`. PASS, INFO and UNKNOWN findings are never waived. An expired waiver does not apply and is listed under expired waivers, and a later entry that is still valid applies instead; a waiver that matches nothing is listed under unused waivers; neither changes the exit code, and `--strict-waivers` turns both into exit 2. A broad waiver (no namespace, kind and name) is flagged in every report. Unknown fields and check ids, missing or blank required fields, bad dates, a `created` date more than one day in the future, and an expiry before `created` or over 365 days after it are input errors (exit 2) that name the file and the entry index. `kshield waivers check <file>` validates a file and prints each entry with the days left before expiry (exit 0 when valid, 2 when not).
- Baselines. `--baseline <scan.json>` on both scan commands marks each finding as `new` or `unchanged` against an earlier scan, using the SARIF fingerprint of the finding as the key. Findings of the baseline that are gone are listed as `absent` (fixed since the baseline). SARIF results carry `baselineState` (`new`, `unchanged`); absent findings stay out of SARIF. A baseline from another profile or with an incompatible `scan.json` schema version is an input error (exit 2). `--fail-on-new` counts only new findings at or above `--fail-on` for the exit code and needs `--baseline`.
- Waivers and baselines in the reports: the text report shows `[WAIVED]` lines with the owner and the expiry date, a waived count in the summary, the expired, unused and broad waiver lists, and a baseline line. The JSON report gives each waived finding a `waiver` block (index, reason, owner, expires, ticket, `original_status`) and a top level `waivers` block (file, sha256, applied, expired, unused, broad), and a top level `baseline` block (file, sha256, new, unchanged, absent). The HTML and PDF reports have a `Waivers` section. SARIF marks waived results with `suppressions` (kind `external`, status `accepted`, the reason as justification) and keeps their level.
- The evidence bundle copies the waivers file into the pack and records its sha256, so the signature covers the accepted risks. `evidence verify` fails when the copy was changed.
- `remediate` skips findings that a waiver in scan.json covers and says how many in `remediation.json` (`waivedSkipped`) and in `MANUAL.md`. `remediate --include-waived` keeps the old behaviour.
- `examples/waivers/.kshield-waivers.yaml`, a sample waivers file.

### Fixed

- SARIF results of `scan cluster` now have a file location, so GitHub code scanning can display them. A finding without a source file gets the URI `cluster/<kind>/<namespace>/<name>` (`cluster/<kind>/<name>` without a namespace) at line 1. It is not a file in the repository. Fingerprints and baselines do not change.

## [0.4.0] - 2026-11-21

### Added

- The `nis2` profile: the same scan, reports and evidence bundles with NIS2 display IDs (`NIS2-K8S-001` and up) and references to Article 21 of Directive (EU) 2022/2555 and the Annex of Commission Implementing Regulation (EU) 2024/2690. `--profile nis2` works on `scan manifest`, `scan cluster`, `checks list` and `checks explain`. 38 of the 40 checks are mapped; KS-WL-006 and KS-WL-013 stay out because no point of NIS2 Art. 21 or of the Annex fits them. The full mapping is in `docs/MAPPING-REVIEW-nis2.md`. NIS2 applies to essential and important entities; for financial entities DORA is lex specialis (Art. 4 of the Directive).
- `checks explain` shows an applicability note for profiles that carry one (`checks explain NIS2-K8S-001 --profile nis2`).
- Engine detection for Triton, Text Generation Inference (including `text-generation-launcher` and `text-generation-router`), Text Embeddings Inference, LocalAI, SGLang, llama.cpp, lmdeploy and TensorRT-LLM, and for Ray Serve by command. Triton, TGI and the other new engines now get findings: a scan of manifests with these engines reports more findings than before, because every check runs on AI workloads only. A non-AI pod stays non-AI.
- The label or annotation `kshield.io/ai: "true"` and the flag `--workload-selector <label selector>` on `scan manifest` and `scan cluster` mark custom images as AI workloads. Engine findings on an opted-in workload are suspect (WARN). `kshield remediate` re-uses the selector recorded in `scan.json`.
- `scan manifest` reads Argo Rollout and ReplicationController workloads, and `remediate` patches them.
- KS-AI-010 (DORA-CH2-036): inference engine other than vLLM without an API key flag, engine env var or gateway auth evidence. It reads the Secret behind `envFrom`.
- KS-AI-011 (DORA-CH2-037): `--debug`, `--allow-http`, `OLLAMA_DEBUG` and `OLLAMA_ORIGINS` with `*` on an inference engine.
- KS-AI-012 (DORA-CH2-038): `--trust-remote-code`, pickle and Keras model files (`.bin`, `.pt`, `.pth`, `.pkl`, `.pickle`, `.ckpt`, `.h5`, `.keras`) on engines other than vLLM, and `s3://` or `gs://` model sources on every engine.
- KS-WL-015 (DORA-CH2-034): hostPath volume outside `/dev`, `/dev/shm` and the GPU devices that KS-WL-005 and KS-WL-014 cover.
- KS-WL-016 (DORA-CH2-035): hostPort on an AI container, with a `remediate` patch that removes it.
- KS-NET-004 (DORA-CH2-039): no NetworkPolicy or Cilium policy restricts ingress to the workload. A policy rule that allows every source does not count.
- KS-AI-004 also checks engines other than vLLM, and accepts the Ingress annotations `auth-signin`, `auth-secret` and `oauth2` as auth evidence besides `auth-url` and `auth-type`.
- The label or annotation `kshield.io/gateway-auth: "true"` on a workload makes KS-AI-001, KS-AI-004, KS-AI-007, KS-AI-010 and KS-AI-013 report INFO that names the annotation, instead of FAIL or WARN. kshield does not verify the gateway. On an Ingress it counts as auth evidence.
- `scan.json` records the `workloadSelector` of the scan when one is set.
- `docs/hardened-engines.md` and the hardened Ollama and vLLM examples in `examples/hardened/`.
- Corpus cases from ai-guard-k8s (regression files, the offending and clean samples) and the TGI, TEI, LocalAI and Triton charts. The chart renderer can render a chart from a git commit.
- KS-AI-013 (DORA-CH2-040): a Gateway API `HTTPRoute` with a Gateway parent that reaches an AI engine Service with no auth evidence. FAIL when nothing protects it, WARN when a Kong plugin is not in the input or the parent Gateway is outside the scanned namespaces.
- Istio auth evidence: an `AuthorizationPolicy` (ALLOW with principals or request principals, DENY of requests without a principal, or a CUSTOM provider) that selects the workload, its Service or the ingress Gateway counts. A policy that relies on JWT principals needs a `RequestAuthentication` on the same target.
- Kong auth evidence: a `KongPlugin` or `KongClusterPlugin` with an auth plugin, bound by `konghq.com/plugins` on an Ingress, Service or HTTPRoute, or by an `ExtensionRef` filter on an HTTPRoute.
- Envoy Gateway auth evidence: a `SecurityPolicy` with `jwt`, `oidc`, `basicAuth`, `apiKeyAuth` or `extAuth` that targets the HTTPRoute or its Gateway.
- KS-AI-001, KS-AI-004, KS-AI-007 and KS-AI-010 report INFO that names the Istio policy or Kong plugin instead of FAIL or WARN when such evidence protects the workload, its Ingress or its Service.
- `scan cluster` reads Istio `authorizationpolicies` and `requestauthentications`, Kong `kongplugins` and `kongclusterplugins`, Gateway API `httproutes` and `gateways`, and Envoy Gateway `securitypolicies` when the CRDs exist. `deploy/rbac/kshield-scan.yaml` has the new get and list rules. A forbidden read gives UNKNOWN for KS-AI-004, KS-AI-007 and KS-AI-013 and exit code 3.
- `kshield remediate --apply` applies the policies of the bundle with server-side apply (field manager `kshield`, no force). It prints the context and the objects, asks for confirmation (`--yes` skips it, no terminal needs `--yes`), checks that the Kyverno, Cilium and Tetragon kinds exist (`--skip-missing-crds`), and supports `--dry-run`, `--apply-patches` (workload patches restart pods, so they are off by default) and `--force-conflicts`. Exit code 4 means the apply failed. A real apply first runs a server-side dry run of every object and applies nothing if one is rejected.
- `deploy/rbac/kshield-apply.yaml`: example ClusterRoles for `--apply` with create and patch only.

### Changed

- The sign-off decision words of the mapping review are `author review` or `rejected`; author review is not a legal or compliance review. The old sign-off row of the DORA review file is removed, the table is empty and waits for a new sign-off for the current profile sha256.
- The `dora` profile has 40 checks (7 new). The profile sha256 changed, so `docs/MAPPING-REVIEW.md` needs a new sign-off.
- Scans stay read-only. `remediate` writes a bundle and changes the cluster only with `--apply`.
- An Istio, Kong or Envoy Gateway object that protects an exposure is reported as INFO, and an Ingress with an auth annotation is still skipped without a finding, as before.

## [0.3.0] - 2026-11-20

### Added

- Enforce mode exempts the pods of a KubeRay RayCluster (the `ray.io/cluster` label) from the `kshield-shell-exec` sigkill guard, so the Ray head, worker and driver pods start under enforce; a bare `ray start` pod without the label stays guarded, and audit mode records every pod as before.
- In enforce mode each `kshield-egress-apiserver` policy also allows the Ray head to reach the pods of its own cluster on 6379 (GCS), 8265 (dashboard), 8266 (job submit), 10001 (Ray client) and 8000 (Ray Serve).

### Fixed

- The KS-RT-001 check no longer rates the head and worker sites of a RayService or RayJob as covered by the enforce shell-exec guard: KubeRay labels those pods with `ray.io/cluster` too, so the guard exempts them, and the check now reports the workloads as unguarded like a RayCluster (the model carries the label with an empty value, because the name of the generated child cluster is unknown from the CR).

## [0.2.0] - 2026-11-18

### Added

- `MANUAL.md` lists which non-AI workloads of a policy namespace break the Pod Security Standards `restricted` profile and which conform, and `remediation.json` carries the same list as `pssNonAI`.
- The Ray API server egress policy is one per autoscaling RayCluster and selects on both `ray.io/node-type: head` and `ray.io/cluster`.

### Fixed

- Ollama false negative: custom images without an `ollama` name or command are now detected via port 11434, `OLLAMA_` env vars and `.ollama` mounts.
- The KS-WL-001 patch no longer refuses Ollama containers whose `.ollama` volume is mounted under `/root`; the mount moves to `/ollama`.

## [0.1.0] - 2026-11-04

### Added

- `kshield scan manifest` scans Kubernetes YAML files, directories or stdin for risks in AI workloads: vLLM, Ollama, KubeRay (RayCluster, RayService, RayJob), KServe, Qdrant and Milvus.
- `kshield scan cluster` scans a live cluster with read-only requests, with namespace filters and an optional `--node-probe` that reads the LSM list and kernel config of each node.
- 33 checks in the `dora` profile: workload hardening, AI serving risks, network egress, runtime guards and cluster prerequisites. Each check cites verbatim excerpts of DORA (Regulation (EU) 2022/2554) and RTS (EU) 2024/1774.
- Report formats: text, JSON (`kshield.report/v1`), self-contained HTML, PDF and SARIF 2.1.0.
- `--deterministic` for byte-identical output and `--fail-on` for CI gating.
- Evidence packs (`--evidence`) with all five reports and a sha256 manifest, optional Ed25519 signing, `kshield evidence keygen` and `kshield evidence verify`.
- `kshield remediate` writes a kustomize bundle with workload patches, Cilium, Tetragon and Kyverno policies in audit or enforce mode, and a `MANUAL.md` for the steps that need a human.
- `kshield checks list`, `kshield checks explain` and `kshield profiles list`.
- Read-only RBAC manifests in `deploy/rbac/`.

[Unreleased]: https://github.com/sv222/kshield/compare/v0.5.3...HEAD
[0.5.3]: https://github.com/sv222/kshield/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/sv222/kshield/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/sv222/kshield/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/sv222/kshield/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/sv222/kshield/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/sv222/kshield/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/sv222/kshield/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/sv222/kshield/releases/tag/v0.1.0
