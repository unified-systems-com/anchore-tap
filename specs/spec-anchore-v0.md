# Anchore Plugin Specification

**A read-only collector for Anchore Enterprise, hosted or on-prem: on a schedule it reads vulnerability findings, SBOMs, VEX statements, policy results and runtime inventory from Anchore's REST API and writes them to the grid as Anchore-owned nodes that hold Anchore's data as Anchore returns it, linked to the `computing_core` nodes for the images, packages and SBOMs they concern, so a FedRAMP vulnerability detection and response (VDR) implementation can read what Anchore knows without going to Anchore.**

## Plugin Identity

| Field | Value |
| --- | --- |
| Slug | `anchore` |
| Display name | TAP Anchore |
| Description | A read-only collector for Anchore Enterprise (hosted or on-prem) that lands vulnerability findings, SBOMs, VEX statements, policy results and runtime inventory on the grid. |
| Kind | Leaf plugin: consumes `computing_core` (package, sbom_document, host as the image host, the Kubernetes vocabulary and the SBOM parser) and, optionally, `aws_core` (ECS nodes it links to by ARN, never rewrites, and creates only where absent and only when `create.ecs` is set, `req-anchore-shared`; no EKS cluster is linked or written, `req-anchore-inventory-kubernetes-6`) and links to the shared `compliance_core` vulnerability when one exists, without writing to `compliance_core`; read by VDR plugins (`fedramp_20x_vdr`, `stackarmor_vdr`) through the grid, with no import, once a later layer maps Anchore's nodes to theirs. |

**Default dimensions.**

| Key | Value | Why |
| --- | --- | --- |
| `anchore.area` | `finding` on finding nodes; `run` on scanner and scan-run nodes; `inventory` on the application, version and asset nodes; `annotation` on VEX annotation nodes; `runtime` on the runtime-observation nodes; `image` on Anchore's image record; `policy` on policy evaluations | Lets a page or Search group the Anchore-specific nodes without listing types. The key is namespaced by this vocabulary, which only this plugin gives meaning. The `computing_core` nodes this plugin writes keep their owner's dimensions and receive none from here. |
| `anchore.instance` | The node's scanner key: the envelope's `instance_name` and the account, as a compact JSON array | Scopes every Anchore-owned node to the instance and account it was read from, so a page can be cut to one account and everything from one account can later be restricted or removed together (`req-anchore-dimensions`). Stamped per node by the collector, not a type default. Never on a shared node. |

## Philosophy

Anchore already does the hard part: it builds SBOMs, matches them against vulnerability feeds, evaluates policy and records VEX statements. A FedRAMP VDR implementation needs those answers on the grid, next to everything else the grid knows, with their provenance. This plugin carries them across. It does not scan, does not decide what a vulnerability means for a FedRAMP factor, and does not write to Anchore. It carries Anchore's data as Anchore returns it and does not interpret, consolidate or judge it: no severity scale, fix model or mapping is applied. How an organisation reads Anchore beside its other scanners is a later layer, shaped once Anchore's data is on the grid.

Six consequences shape v0:

1. **Read-only, always.** Every call is a GET. Anchore's export jobs, annotation writes, asset-adding jobs and inventory POST and DELETE endpoints are never called, so the credential can be a read-only role and a bug here cannot change Anchore.
2. **Anchore's data in Anchore's shape; link, never merge.** Findings, scanners, scan runs, applications, versions and assets, VEX annotations and runtime observations are Anchore-owned nodes. Packages, SBOM documents and images are `computing_core`'s, because they describe the artifact and not Anchore's view of it. Anchore-owned nodes link to those and to the shared `compliance_core` vulnerability by edges. That stood without exception until 2026-11-17. By the maintainer's ruling of that date there is one: beside each of its own findings Anchore also writes `compliance_core`'s neutral finding, creates the shared vulnerability record a finding names when the grid holds none, and gives a record with no CVSS score the one Anchore returned (`req-anchore-neutral`). It still changes nothing else on a record another producer shares.
3. **Three states, never two.** A scope Anchore could not be asked about, a scope the instance does not offer, or an image whose analysis has not finished is recorded as *not read*, never as clean. A fact nothing observed is `null`. A run resolves only what that run actually read.
4. **A run names what it read and from where.** The instance, its reported version and its feed freshness are recorded on every scan run, so a finding can be judged against the data behind it.
5. **The API is a contract we can check.** Anchore changes its OpenAPI file on its own schedule and differs between hosted and on-prem. A committed extract of what we consume is tested offline, compared against the vendor's published file on a schedule, and compared against the configured instance at the start of every run.
6. **Unsigned does not mean verified.** Anchore's SBOMs come from an authenticated API and carry no signature. They are parsed under `computing_core`'s source-authenticated outcome and recorded as such; over plain `http` they are recorded and not parsed. They are never marked verified.

**Prior art, and what it changed.** Surveyed 2026-10-28 and 2026-10-29, documented from each project's own docs and Anchore's published OpenAPI file (version 2.20.0, 273 paths, Apache-2.0), not run. Anchore's own export jobs (one CycloneDX VDR, VEX or SBOM file per application version) were rejected as the ingest path: they are POST calls that create work on Anchore, so the credential could not be read-only, they are asynchronous, and they cover only application versions, losing per-image detail. `grype-tap` (this organisation) supplied the rules this plugin inherits: findings keyed by what they assert, resolve only what was scanned, three states, and operator settings never read from user-editable nodes. `anchorecli` targets the older Engine `/v1` API and no Anchore-maintained Python client for Enterprise `/v2` was found, so the client is ours, over `requests`.

**Provenance markers.** *Documented* (read from the OpenAPI file and Anchore's docs, 2026-10-28 and 2026-10-29): every endpoint, schema and field named below. *Designed* (this document): every node, edge, key and rule. *Observed*: nothing yet. No Anchore instance has been called; a trial instance is requested. Every parser, field mapping and "same on hosted and on-prem" claim is provisional until a recorded response from a real instance replaces it, and no requirement below reaches `Implemented` before that.

## Goals

| # | Name | Description |
| --- | --- | --- |
| 1 | Everything Anchore Knows | Findings, SBOMs in three formats, VEX annotations, policy results, the application graph and runtime inventory all reach the grid. |
| 2 | Read-Only By Construction | Only GET calls exist in the client; a read-only credential is enough. |
| 3 | Never Clean By Omission | A scope, an image or an instance feature not read is recorded as not read; unobserved facts are `null`. |
| 4 | Hosted And On-Prem | One client and one set of nodes serve both, with every difference between them kept in a ledger and observed before it is asserted. |
| 5 | Detect API Drift | Offline contract tests, a scheduled comparison with the vendor's file, and a per-run self-test against the configured instance catch a changed API before bad data lands. |
| 6 | Anchore's Shape, Linked | Anchore's data is stored as Anchore returns it, in Anchore-owned nodes linked to the `computing_core` and shared vulnerability nodes it concerns; no interpretation is applied. |
| 7 | Standard Pages, No Custom Surface | The plugin ships five pages built only from tap_web's standard panels over Gryphon searches (`req-anchore-pages`); no panel type, template, stylesheet or script of its own. Until 2026-11-18 this goal read "backend only, no page or panel ships"; the maintainer asked for the standard pages on that date. |

## Requirements

| RID | Name | Status | Notes |
| --- | --- | --- | --- |
| req-anchore-connection | [Connection And Credential](#connection-and-credential) | Proposed | One operator-owned secret envelope per Anchore instance holds the credential and what reaching the instance needs; never fields on a node |
| req-anchore-run-configuration | [Run Configuration](#run-configuration) | In Development | Each run reads one run configuration: its settings name the account and what to read, its secret_ref the envelope; every setting is required |
| req-anchore-run-report | [Run Report](#run-report) | In Development | The run reports through the context core hands it: one `account` scope, finished complete, partial (a read it attempted did not return) or failed |
| req-anchore-client | [The Read-Only Client](#the-read-only-client) | Proposed | A thin `requests` client, GET only, cursor paging, timeouts, backoff, TLS verification on |
| req-anchore-limits | [Operator Limits](#operator-limits) | In Development | The response size cap, the batch size, a run time limit and how many requests are open at once, set per run configuration; one write per image |
| req-anchore-observe | [The Trial Observation Command](#the-trial-observation-command) | Proposed | A read-only command that records what an instance returns, in a fixed order, locally, so shapes are observed before they are parsed |
| req-anchore-probe | [Probe And Provenance](#probe-and-provenance) | In Development | Version, status and feed freshness read first and recorded on the scan run |
| req-anchore-selftest | [Per-Run Schema Self-Test](#per-run-schema-self-test) | In Development | The instance's own spec is checked against the committed extract before any data is read; error, warn or pass |
| req-anchore-contract-extract | [Contract Extract And Offline Tests](#contract-extract-and-offline-tests) | Proposed | A script-generated extract of the consumed paths and schemas, and tests against it with no network |
| req-anchore-drift-ci | [Scheduled Drift Check](#scheduled-drift-check) | Proposed | A scheduled workflow compares the vendor's public file with the extract and fails on drift in what we consume |
| req-anchore-states | [Three States And Resolution](#three-states-and-resolution) | Proposed | Not read is never clean; null is unobserved; a run withdraws only what it read, and absence from a read is withdrawn, not resolved |
| req-anchore-withdrawal | [Withdrawal When An Image Stops Running Or Leaves Anchore](#withdrawal-when-an-image-stops-running-or-leaves-anchore) | Implemented | With the run's reconcile authority, the findings of an image that stopped running (`not_running`) or that Anchore no longer holds (`target_not_returned`) are withdrawn; without it, and whenever the evidence is missing, nothing is |
| req-anchore-scope-walk | [The Scope Walk](#the-scope-walk) | Proposed | Images, sources and application versions walked with GET calls; what is read at each |
| req-anchore-scope | [Collection Scope](#collection-scope) | In Development | Settings that narrow the image walk to what Anchore's inventory reports as running, by AWS account, context prefix and repository prefix, and say which runtime records become nodes; the operator must state running-only or everything; out of scope is never clean |
| req-anchore-findings | [Findings And Vulnerabilities](#findings-and-vulnerabilities) | In Development | Anchore-owned scanner, scan-run and finding nodes holding Anchore's fields as returned, keyed by what they assert and linked to the shared vulnerability |
| req-anchore-sbom | [SBOMs](#sboms) | In Development | Three formats stored as documents; CycloneDX parsed into packages under the source-authenticated outcome, and findings joined to them |
| req-anchore-application | [The Application Graph](#the-application-graph) | Proposed | Application, version and asset nodes with the version chain and edges to image hosts and SBOM documents |
| req-anchore-vex | [VEX Annotations](#vex-annotations) | Partial | One annotation type for image and application-version scope, with edges to its scope and its subject |
| req-anchore-policy-result | [Policy Results](#policy-results) | Proposed | Version-level policy status and counts stored on the application version |
| req-anchore-image | [Anchore's Record Of An Image](#anchores-record-of-an-image) | In Development | One Anchore node per image for its analysis state and the record as returned; the image's host is given its name and operating system |
| req-anchore-record | [Records Kept As Returned](#records-kept-as-returned) | In Development | Each Anchore-owned node keeps the upstream record it was made from, every key, beside the fields taken from it |
| req-anchore-image-policy | [Policy Evaluation Per Image](#policy-evaluation-per-image) | In Development | Anchore's pass or fail verdict on each image, per tag and policy, with the evaluation as returned |
| req-anchore-base-image | [Base Image Attribution](#base-image-attribution) | In Development | Each finding says whether its package came with the base image and which base; an image is joined to the images it was built on |
| req-anchore-vulnerability-filter | [The Vendor Filter](#the-vendor-filter) | Implemented | Whether findings the vendor will not fix are read is the run configuration's stated choice, sent on every vulnerability read; never Anchore's default |
| req-anchore-inventory | [Runtime Inventory: Images In Use](#runtime-inventory-images-in-use) | In Development | The flat list of images in use, per context, with when each was last seen |
| req-anchore-inventory-kubernetes | [Runtime Inventory: Kubernetes](#runtime-inventory-kubernetes) | In Development | Cluster, namespace, node, pod and container written into `computing_core`'s Kubernetes types when `create.kubernetes` is on, joined to the image host |
| req-anchore-shared | [Shared Nodes With Provider Collectors](#shared-nodes-with-provider-collectors) | Proposed | The provider collector wins. Anchore never writes an existing provider-owned node; by default it only links, and with `create.ecs` it creates the ECS nodes the grid lacks |
| req-anchore-inventory-ecs | [Runtime Inventory: ECS](#runtime-inventory-ecs) | Proposed | Container joined to `aws_core`'s ECS container by ARN and to the image host; tasks, services and absent nodes written only with `create.ecs` |
| req-anchore-differences-ledger | [Hosted And On-Prem Differences](#hosted-and-on-prem-differences) | Proposed | The ledger of known and unknown differences, refreshed from the trial and from each run's self-test |
| req-anchore-fips | [FIPS Posture](#fips-posture) | Proposed | `requests` over system OpenSSL, no native binary, declared in `[fips]` |
| req-anchore-coverage | [Coverage Of Anchore's API](#coverage-of-anchores-api) | In Development | Every read in Anchore's API is landed on the grid, planned, or excluded with its reason; the table is generated and checked |
| req-anchore-dimensions | [Dimensions](#dimensions) | Implemented | Each dimension key the plugin stamps has a declared Dimension node; `anchore.instance` on its own nodes only |
| req-anchore-neutral | [The Neutral Finding](#the-neutral-finding) | Implemented | Beside each Anchore finding, `compliance_core`'s neutral finding with its carrier and vulnerability edges; the shared vulnerability record is created when absent and given Anchore's CVSS where it has none |
| req-anchore-pages | [The Standard Pages](#the-standard-pages) | Implemented | Five pages over the plugin's own data: vulnerabilities, images, one image, its SBOM, collection health |
| req-anchore-event-time | [Event Time](#event-time) | Implemented | Each model names the field that says when the thing happened in the world, or states that it has none; no edge type declares one |
| req-anchore-nongoals | [v0 Non-Goals](#v0-non-goals) | Proposed | What this plugin deliberately does not do, and who owns it |

### Connection And Credential
----
RID: `req-anchore-connection`

Status: `Proposed`

How the collector reaches an Anchore instance and authenticates. The instance's name, the base URL, an optional CA bundle, the scheme and the credential live together in one operator-owned secret envelope per Anchore instance, never in a field on a grid node: whoever can edit a node must not be able to point a credential at another host (the same rule `grype-tap` states for its settings), and keeping the host and the credential in one file means editing a second file cannot redirect it either. The envelope holds the credential and exactly what an envelope-only liveness check needs to reach the host and authenticate; which account to read, and everything else a run decides, is the run configuration's (`req-anchore-run-configuration`; ruled 2026-11-27, maintainer, replacing the earlier rule that kept the account with the credential, because that rule allowed only one account per envelope).

#### Implementation

The secret is a plugin secret, not a core one: its consumer is the Anchore collector, so the envelope's scope is `anchore` (the consumer, never the issuer), its key is chosen by the operator to name the instance, and the file is `<key>.secret.json` under the secrets root, never in a repository. Its kind is `anchore_api_credential`, a kind this plugin owns: the collector validates `data` against the plugin's JSON Schema (`tap_plugin/anchore/schemas/anchore_api_credential.schema.json`, strict, a `description` on the top level and every field) with `require_secret_kind` before any request. `data` holds:

- `instance_name`: the operator's name for the Anchore instance; with the configuration's account, the scanner's identity and so part of every key (anchore-tap#106). It is the envelope's, not a configuration's (ruled 2026-12-06), because one envelope reaches one instance: every configuration that uses the envelope shares the name and none can disagree. Changing it starts a new scanner; two installations must not share one. Required.
- `base_url`: the API root including `/v2`; it is `http://` or `https://` as written (`req-anchore-connection-4`), and the hosted URL and an on-prem `https://<host>:<port>/v2` both fit. Required.
- `scheme`: `basic`, `api_key` or `bearer`, which selects the credential fields and admits no others. `basic` has `username` and `password`; `api_key` has `key`, sent as the user `_api_key` that Anchore documents; `bearer` has `token`, a token already minted and held in the envelope. The client never calls a token endpoint, because obtaining a token is a POST and the client sends only GET; minting and renewing the token is the operator's, out of band, and a change to any value takes effect on restart.

The envelope's description states the least-privilege shape: a read-only Anchore role. Which of the three schemes the hosted service accepts, and what a read-only credential can read, is unknown until the trial (see the differences ledger).

A run reads only the envelope its run configuration's `secret_ref` names; together they are one Anchore instance and account and yield one scanner, whose key is the envelope's `instance_name` and the configuration's account (`req-anchore-scope-walk-4`); the address in `base_url` is how the instance is reached, not what it is, and is not part of the key (anchore-tap#106). Whether the collector is configured is the configuration's self-test: the envelope resolves, its `data` is valid, and the settings are valid. An envelope or settings that fail validation fail only that configuration's run, visibly, naming `anchore:<key>`; other configurations still run.

These credentials are undetectable by the secret scanner: a password, an Anchore API key and a bearer token carry no issuer prefix, so no `CredentialPattern` is added and no entropy rule is used (an entropy rule was measured to produce only false positives). Protection rests on the envelope layer, the leak guard and `.gitignore`, and on redaction: the credential is passed to `requests` as an auth tuple or a header, never interpolated into a URL, any object holding it omits it from its `__repr__`, and a failure names `anchore:<key>`, never a value. Nothing in this section is read from a node, and the credential value never appears in a log, a scan-run field or an error message.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-connection-1 | Settings Are Not Nodes | Proposed | No node type declares a base URL, credential, account or CA-bundle field, and the collector reads none from the grid. | |
| req-anchore-connection-2 | Secret Never Echoed | Proposed | The credential is absent from logs, scan-run properties and exception text, including when a request fails. | |
| req-anchore-connection-3 | Scheme Is Declared | Proposed | The envelope names Basic, API key or bearer; an unknown scheme refuses the run before any request, and the bearer scheme uses a token supplied in the envelope, never one the client fetches. | The accepted schemes on the hosted service are not observed. |
| req-anchore-connection-4 | Scheme Is The Operator's | Proposed | A `base_url` is `http://` or `https://` exactly as written and the client never changes it; any other scheme is refused before any request. The scheme is not part of the scanner's key (`req-anchore-connection-7`). An instance read over plain http has its credential and every response cross the network unencrypted, so each run records a `PLAINTEXT_TRANSPORT` warning and the observation command prints one. | The first version refused plain http with no override. It is now the operator's choice, stated and warned, because the operator knows the network the instance is on; a FedRAMP deployment should still use https. Anchore's on-prem docs show an `http://` example on port 8228. Nothing else relaxes: no redirect, no userinfo, requests bound to the configured root. |
| req-anchore-connection-5 | Redirects Are Refused | Proposed | The client follows no redirect: a 3xx response is an error recorded on the run, so the credential can never reach another origin (host, port or scheme). | A negative test redirects to the same host on another port and to another host, and expects the refusal before any second request. |
| req-anchore-connection-6 | Account Is Required And In The Key | Proposed | The run configuration's `account` setting is required; settings without it refuse the run before any request, and the scanner key always includes it. The effective account is read from `GET /account` and a mismatch with the setting is an error (`req-anchore-probe-4`). | Whether a credential authenticates without the `x-anchore-account` header is unobserved; Anchore's documentation says `/account` answers for the authenticated user with the header applied. If an observation shows the login needs the header, the account returns to the envelope under the liveness test. |
| req-anchore-connection-7 | Strict Base URL, Not Identity | Proposed | A `base_url` with userinfo, a query or a fragment is refused before any request; host and scheme are lower-cased and the path is preserved as configured, as the API root recorded on the scanner and each run. The address is not part of the scanner key: a test asserts that one `instance_name` and account reached at another host, port or scheme give one key and one set of findings. The collector cannot tell an alternate address of one installation from two installations given one name, so a run whose scanner was last reached at another address records an `INSTANCE_ADDRESS_CHANGED` warning naming both roots. That run is an identity drift (IR4; owner rulings ID3 and ID5, 2026-12-07): it writes everything it reads but resolves no finding, withdraws no VEX annotation and supersedes no policy verdict by absence, each listed as not read, and the account scope ends `partial` with reason `identity_drift`. The baseline is the address on the scanner's own node, which that run moves, so the hold lasts one run and the next run at the new address resolves as usual. Anchore reports no install id, so the collector does not call `confirm_instance` and keeps no install-id comparison; core's IR5 checks cover several envelopes naming one instance. | One instance must have one key, however it is reached. The first version keyed on the canonical root, so a second proxy port minted every image and finding again under a second scanner and the first set never closed (anchore-tap#106, observed 2026-12-05 through a Teleport app proxy). Anchore returns no identifier for the installation (the 2.20.0 OpenAPI file and the docs, searched 2026-12-05: `/system/services` `host_id` names a service host, `/system/deployment-history` an upgrade, integration UUIDs an agent), so the operator names it. |
| req-anchore-connection-8 | One Envelope Per Instance | Proposed | An envelope in scope `anchore` holds one instance's name, base URL, CA bundle, scheme and credential together and nothing else; every configuration naming it reads under its `instance_name`; a run reads only the envelope its configuration names, and no connection setting is read from a node, a configuration or a second file. | Editing another file must not redirect a credential. Several configurations may name one envelope, one per account. |
| req-anchore-connection-9 | One Scanner Is Never Read Twice At Once | Proposed | Two configurations may yield the same scanner key (the same `instance_name` and account); their runs never overlap, so one scanner's findings are never withdrawn from two reads taken at different times. The collector declares `OVERLAP_WITHIN_CONFIGURATION` and `OVERLAP_ACROSS_CONFIGURATIONS` false. | Before run configurations, two envelopes with one scanner key were both refused at discovery. Refusing a duplicate across configurations would need a check core does not offer. |
| req-anchore-connection-10 | Strict Credential Schema | Proposed | The `anchore_api_credential` data schema is strict: the fields of the named scheme only, none missing, every field described; a wrong kind or shape fails that instance's run before any request, naming `anchore:<key>` and never a value. `instance_name`, `base_url`, `scheme` and `ca_bundle`, and only they, are marked `"x-tap-secret": false`, and `instance_name` and `base_url` are marked `"x-tap-instance"` `name` and `address` so core's IR5 agreement check compares the envelopes that name one instance (tap#1862); an `instance_name` with a control, format or separator character (Unicode Cc, Cf, Zl, Zp) is refused, since it rides every key and every report unmasked,, so core's masker leaves them readable in run reports and logs and masks the credential fields (`req-tap-cares-secrets-masker-6`). | The consumer owns kind validation. Before the marks, the address and scheme were masked in every report too. |
| req-anchore-connection-11 | Undetectability Is Recorded | Proposed | The spec states that these credentials have no scannable shape and that no pattern or entropy rule covers them; a test asserts no `CredentialPattern` was added for them. | Silence would look like coverage. |
| req-anchore-connection-12 | No Credential In A URL Or A Repr | Proposed | The credential reaches `requests` as an auth tuple or header only; no URL, `__repr__`, log line or exception text contains it, and a test fails a request with each scheme and searches all of them. | Extends `req-anchore-connection-2`. |

### Run Configuration
----
RID: `req-anchore-run-configuration`

Status: `In Development`

Each run of the collector reads one run configuration (`req-tap-cares-runconfig-schema`, tap 0.6.0). The configuration's `secret_ref` names the `anchore_api_credential` envelope that reaches the instance (`req-anchore-connection`), and its settings say which account to read and what to read. The settings schema is the plugin's own (`tap_plugin/anchore/schemas/anchore_run_configuration.schema.json`, strict, a `description` on the top level and every field), declared on the collector as `CONFIG_SCHEMA` at `CONFIG_SCHEMA_VERSION` 5, and the envelope's schema is declared as `SECRET_KINDS`. Version 2 put `instance_name` in the settings and version 3 moved it to the envelope (ruled 2026-12-06). A step sees only the settings, so the 1→2 step passes a configuration unchanged and the 2→3 step refuses one still holding the name until the operator has moved it, so a name is neither invented nor discarded unseen. Version 4 requires `sbom.plaintext_sources` (George Q97d) and version 5 requires `vulnerabilities.vendor_only` (anchore-tap#128); each step refuses a configuration that does not state its setting, naming it, rather than choose for the operator.

#### Implementation

The settings, every one required, so no choice is taken from an absence (ruled 2026-11-27, maintainer):

- `account`: the Anchore account, part of every key, sent as `x-anchore-account` on every request.
- `scope`: which images are read (`req-anchore-scope`); `scope.running_only` is required within it, and the three selectors may be absent, because an empty selector list is refused.
- `inventory_max_age_hours`: how recent a running record must be (`req-anchore-scope`).
- `limits`: `max_response_mib`, `max_batch_rows` and `run_time`, each required, and the optional `max_concurrent_requests`, which is 4 when left out; `run_time` is a choice, `{"kind": "unlimited"}` or `{"kind": "minutes", "minutes": N}`, so that no limit is stated rather than taken from a null, and core's typed form can draw it (`req-anchore-limits`).
- `create`: `kubernetes` and `ecs`, each required (`req-anchore-scope`, `req-anchore-shared`).
- `sbom`: `plaintext_sources`, required (`req-anchore-sbom-10`).
- `vulnerabilities`: `vendor_only`, required, sent on every vulnerability read (`req-anchore-vulnerability-filter`).
- `annotation_excluded_keys`: annotation keys never stored, beside the keys `computing_core` refuses (`req-anchore-inventory-kubernetes-5`); an empty list excludes nothing more. Settings that still carry `annotation_allowlist` are refused, because read under the new rule they would store every key their author meant to leave out.

The plugin ships no configuration: a configurable collector's configurations come from an operator or a boot profile's `configurations` section (`req-tap-cares-runconfig-seed-guard-2`). `schemas/examples/anchore.settings.example.json` holds the values the plugin used before run configurations (64 MiB, 5000 rows, no time limit, Kubernetes on, ECS off, 24 hours), which are the values to seed when moving an existing envelope.

At run start the collector resolves the envelope and validates it and the settings; either failing ends the run before any request, naming `anchore:<key>`. The probe then reads `GET /account` and requires the configured account (`req-anchore-probe-4`), and the collector confirms that account with core (`confirm_account`) before its first batch, so core ends a run misconfigured when this configuration's previous run reached another account (`req-tap-cares-runconfig-credential-6`).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-run-configuration-1 | One Configuration Per Run | Implemented | A run reads only its configuration's settings and the one envelope its `secret_ref` names; it reads no other envelope in scope `anchore`, and a `secret_ref` in any other scope is refused before it is resolved. | `tests/test_collector_run.py`. Core checks the envelope's kind (`SECRET_KINDS`), not its scope. |
| req-anchore-run-configuration-2 | Every Setting Is Required | Implemented | Settings missing `account`, `scope.running_only`, `inventory_max_age_hours`, any `limits` key, either `create` key, `sbom.plaintext_sources`, `vulnerabilities.vendor_only` or `annotation_excluded_keys` are refused before any request, naming no value. | `tests/test_collector_limits.py`, `tests/test_anchore_credential.py` |
| req-anchore-run-configuration-3 | The Envelope Holds No Run Setting | Implemented | The envelope schema refuses `account`, `scope`, `inventory_max_age_hours`, `limits`, `create` and `annotation_excluded_keys`; an envelope in the old combined shape is refused. The settings schema refuses `instance_name`, which is the envelope's. | `tests/test_anchore_credential.py` |
| req-anchore-run-configuration-4 | The Account Is Confirmed With Core | Implemented | After `GET /account` names the configured account, the run calls `confirm_account` with it before any batch; core's refusal ends the run with nothing written. | `tests/test_collector_run.py` |
| req-anchore-run-configuration-5 | The Run Records Its Configuration | Implemented | The scan run's `settings` carry the configuration's entity id and version beside the settings as applied. | `tests/test_collector_run.py` |
| req-anchore-run-configuration-6 | Self-Test Reads The Configuration | Implemented | `self_test(config)` passes when the envelope resolves and the envelope and settings validate, and reports `NOT_CONFIGURED` otherwise; it makes no request. | `tests/test_collector_run.py` |
| req-anchore-run-configuration-7 | Core Accepts The Declaration | Implemented | The settings schema carries an `$id` and a top-level `object` type, so core's `create_run_configuration` accepts a configuration of `anchore:anchore`, and a run fired through core's `run_collection` with it closes the job with the report the collector wrote. | `tests/test_collector_run.py::TestThroughCore` |

### Run Report
----
RID: `req-anchore-run-report`

Status: `In Development`

The collector reports a run only through the context core hands to `run(self, ctx)` (`req-tap-cares-run-report`, tap's run-report release): its diagnostics, summary and counts go on `ctx.report`, its data through `ctx.submit_grift`, and the account through `ctx.confirm_account`. It keeps nothing on the instance for core to read.

#### Implementation

**One scope.** One configuration is one instance and account, so a run declares one scope, kind `account` (TAP's convention), keyed by the configured account, as soon as the configuration resolves. A configuration that does not resolve raises before any scope is declared, and core closes that run `failed` / `error` with `scopes_declared = undeclared`.

**How the scope ends.**

- `complete`: every read the run attempted returned.
- `partial`: the run wrote what it read, but a read it attempted did not return. The shortfall codes are `IMAGE_NOT_READ`, `RUN_TIME_LIMIT_REACHED`, `SBOM_NOT_READ`, `INVENTORY_NOT_READ` and `ECS_CONTAINERS_NOT_READ`. The first code to occur, lower-cased, is the scope's reason, and the scope's message lists each code. Each is also still a warning.
- `failed` / `scanner_skipped`: the probe, the self-test, the image list or a response the committed contract does not describe stopped the scanner. Stopped before the first write, nothing was written (`NOTHING_WRITTEN`); stopped partway, the image writes made before the stop stay and the report says how many (`RUN_STOPPED`, `req-anchore-limits-9`). The run also raises, so core concludes `failed` / `error`.

Other warnings are about the data, not the read (a repeated or unidentified image-list entry, a value the model cannot hold, a stale feed, plain http), so they leave the scope `complete` (`req-tap-cares-run-conclusion-6`). An image Anchore has not finished analyzing, or one outside the configured scope, was not asked for, so it is not a shortfall either. The scan run's `scopes_read` and `scopes_not_read` keep the per-image record, as before.

**Withdrawals.** Every run says what the withdrawal step did (`req-anchore-withdrawal`): `WITHDRAWALS`, with the findings and images withdrawn per reason, the probes spent, the images not probed for budget, the inconclusive probes and the images with no record of their tags; or `WITHDRAWALS_HELD`, with the reason the step withdrew nothing (reconcile authority off, identity drift, the time limit). Both are information: they do not change how the scope ends.

**Counts.** The report's component counts are `findings`, `withdrawn`, `withdrawn_not_running`, `withdrawn_target_not_returned`, `images_read`, `images_not_read`, `images_partly_written` (those of the images not read whose write was refused after part of it had landed), `sboms`, `runtime_images` and `ecs_links`; all but `images_partly_written` are the same figures as the summary line.

The plugin registers no report extension.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-run-report-1 | One Account Scope | Implemented | A run whose configuration resolves declares exactly one scope, `account:<configured account>`; a full read seals `complete` / `complete` with that scope `complete`. | `tests/test_collector_run.py::TestRunReport` |
| req-anchore-run-report-2 | A Lost Read Is Partial | Implemented | A run in which any read it attempted did not return seals `complete` / `partial` / `scope_partial`, with the scope `partial` and the first shortfall code as its reason: an image, the run-time limit, an SBOM, the inventory, the ECS container list, a Kubernetes list, the ECS task or service list (or the ECS creation step it feeds), a policy evaluation, a VEX list or an ancestor list. A run whose only warnings are about the data seals `complete`. | `tests/test_collector_run.py::TestRunReport` |
| req-anchore-run-report-3 | A Skipped Scanner Fails | Implemented | A run whose scanner is skipped records the scope `failed` / `scanner_skipped`, sets the summary, and raises, so it seals `failed` / `error`. | `tests/test_collector_run.py::TestRunReport` |
| req-anchore-run-report-4 | Undeclared Only When Unconfigured | Implemented | A configuration that cannot be used raises before declaring a scope, and the run seals `failed` / `error` with `scopes_declared = undeclared` and a `NOT_CONFIGURED` error. | `tests/test_collector_run.py::TestRunReport` |
| req-anchore-run-report-5 | Nothing Read Off The Instance | Implemented | The collector calls no `record_*`, sets no `summary` or `results`, and calls `submit_grift` and `confirm_account` only on the context. | `tests/test_grift_header.py`, `tests/test_collector_run.py` |
| req-anchore-run-report-6 | A Refused Account Fails The Scope | Implemented | When core refuses the account (`AccountMismatchError`), the run records the scope `failed` / `account_mismatch`, sets the summary, writes nothing and raises core's error again unchanged; the report seals valid, `failed` / `failed`. | `tests/test_collector_run.py::TestRunReport` |

### The Read-Only Client
----
RID: `req-anchore-client`

Status: `Proposed`

A small client over `requests` (a direct dependency of core already; no Anchore-maintained Python client for Enterprise `/v2` exists, and `anchorecli` targets the older `/v1`). It exposes reads only.

#### Implementation

`tap_plugin/anchore/client.py`. One `requests.Session` with TLS verification on (the configured CA bundle when set), a connect and read timeout on every call, bounded retry with backoff on connection errors, 429 and 5xx, and a `Retry-After` respect. Paging follows the cursor or page parameters each endpoint declares in the extract. The client defines `get` and nothing that sends a body or uses another verb; enforcement is at the transport, not by reading source: every request leaves through one `Session` subclass whose `send` rejects any method but GET, any URL that is not https or is outside the configured API root, and any override of certificate verification, client certificate or proxies, before anything is sent. The guards are in `send`, so remounting an adapter does not bypass them, and the client does not expose its session; negative tests post, remount, and override `verify`. A source scan for other verbs is a secondary check, since it alone can be bypassed by an alias or by `Session.request(method=...)`.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-client-1 | GET Only | Proposed | Every request passes through one transport that rejects any method but GET before sending; `session.request("POST", ...)`, an aliased method and a request from another module are each refused. | Negative tests for each; the source scan is secondary. |
| req-anchore-client-2 | Verified TLS | Proposed | Certificate verification is on; it is turned off by no setting. | A private CA is the `ca_bundle` setting. |
| req-anchore-client-3 | Bounded Retries | Proposed | Retries are limited in count and total time, and honour `Retry-After`; exhaustion is a recorded failure, not a silent empty result. | Ties to `req-anchore-states`. |
| req-anchore-client-4 | Bound To The API Root | Proposed | The adapter refuses any request whose URL is not under the configured API root, so the session that holds the credential cannot be used against another host, port or path root; tests drive the public session at each. | A direct session call must not exfiltrate the credential. |

### Operator Limits
----
RID: `req-anchore-limits`

Status: `In Development`

Four resource limits the operator sets per run configuration, in the settings' required `limits` object (`req-anchore-run-configuration`).

#### Implementation

| setting | type | value before run configurations | meaning |
| --- | --- | --- | --- |
| `limits.max_response_mib` | integer, 1 to 1024 | `64` | The largest response body the client reads, in mebibytes. |
| `limits.max_batch_rows` | integer, 100 to 200000 | `5000` | The most rows, nodes and edges together, one batch of a run holds. |
| `limits.run_time` | `{"kind": "unlimited"}`, or `{"kind": "minutes", "minutes": N}` with N 1 to 10080 | `{"kind": "unlimited"}` | How long a run may keep starting new reads, counted from its first request. Until v0.3.0 this was `limits.max_run_minutes`, an integer or null. |

| `limits.max_concurrent_requests` | integer, 1 or more, no upper bound | one at a time | How many requests to Anchore a run has open at once while it reads images. Optional: 4 when left out. |

The first three are required and have no default in code. `limits.max_concurrent_requests` is the one optional limit: left out, it is 4, by the owner's ruling (2027-01-01), a stated exception to explicit-over-silent, as `create.packages_from_findings` is.

**Requests open at once.** Anchore answers several requests at the same time, and nearly all of a run's requests are the reads of its images: vulnerabilities, ancestors, policy evaluations, SBOMs, VEX annotations and the malware result. With `limits.max_concurrent_requests` above 1, that many worker threads each take one image and make its reads one after another, ahead of the run. A worker only fetches: it touches no grid row, no report and no shared state, and it has a client and connection of its own. The run's own thread then takes the images in the order Anchore listed them and does everything else as it always has, through the same code, using the answers the workers kept in place of requests: it decides what the answers mean, reads the grid, stages the rows and makes the one write per image. So what a run writes, what it lists as read and not read, and what it reports do not depend on the number; only the waiting is shared out.

- At most that many requests are open at once, and the answers of at most that many images are held in memory at once. An image is several responses (vulnerabilities, ancestors, one policy evaluation per tag, three SBOMs, VEX annotations, malware), each up to `limits.max_response_mib`, and all of an image's responses are kept until its turn. So the most held is that many whole images' responses, where a run at 1 holds one image's: `limits.max_response_mib` caps each response, not the total. The next image is started only when one has been written.
- At 1 nothing is read ahead: the run reads one image, writes it, and reads the next, as every version before this one did.
- The plugin sets no upper bound and adds no pacing. A request Anchore answers with 429 is retried by the client exactly as before; one still refused leaves its image not read, which withdraws nothing. A run that met any 429 says how many, and at what number, in one `REQUESTS_THROTTLED` warning, so the operator knows to lower it. That line is reporting only.
- The reads outside the image walk are unchanged and one at a time: the probe, the self-test, the image list, the runtime inventory, the probes of images Anchore no longer lists, and the ECS and Kubernetes lists.
- A response the committed contract does not describe stops the scanner when its image's turn comes, as before. The workers are told to stop, the reads in flight finish or reach their own ceiling, and no image after them is started.

The setting was added in run configuration version 6. A version 5 configuration needs no change: it is carried to version 6 as it is and reads 4 at a time.

**The response cap.** It was a constant of 64 MiB. A body the instance declares larger than the cap, or that grows past it while streaming, is not read: the read fails as it did before and its scope is recorded as not read. Nothing is truncated. The largest bodies are SBOMs, so raising the cap is how an operator reads a very large one, and lowering it bounds memory on a small host.

**The run time limit.** Checked before each image is started, and once more before the inventory steps that make further reads (ECS creation and the Kubernetes lists). Once the limit has passed:

- the images already started finish and are written; each read is bounded by the client's own per-request budget, so a run can overshoot the limit by the reads of as many images as `limits.max_concurrent_requests` allows at once (one image, at 1);
- every image not yet started is recorded as not read under `image:<digest>`, naming the limit, and nothing of it is withdrawn: its findings stay as they were (`req-anchore-states`);
- ECS creation and the Kubernetes writes, where enabled, are recorded as not read under `create:ecs` and `create:kubernetes`;
- what was read is written, the run is recorded with its settings, and a warning says how many images were left.

The limit does not cover the probe and self-test, which have their own ceilings, and it is per run: another configuration's run has its own clock. Images are read in the order the scope selects them, so a run that keeps hitting the limit keeps reading the same first images; there is no rotation in v0, and the not-read list is where that shows.

**One write per image (owner ruling Q52, 2026-12-05).** A run writes each image as soon as it has read it, one `ctx.submit_grift` call per image, and ends with two more: the running inventory (Kubernetes, ECS, runtime records), which links to image hosts the image writes landed and is skipped when there is none, then the scanner and the run record, which only then knows what the run read. They are separate so that a refused inventory write cannot take the run record with it; a refused run record is reported like any other refusal, and the run then has no record on the grid. Nothing is held back for one write at the end, so the images read before the run time limit, or before a stop, are on the grid. The unit is one image, with no setting: an image's write holds everything about that image (its record and tags, its ancestors, its SBOM documents and packages, its findings and their resolution, the neutral findings, its VEX annotations and their withdrawals, its policy evaluations) and the shared records it was the first to name (a vulnerability record, a base-image host). A later image names those by natural key: an edge end that named an earlier write's node by ref is renamed by that node's key. A record an earlier write created and a later image changes (a CVSS score a later finding carries, an image host's facts) is sent again whole, because a re-written GRIFT node replaces its row.

A refused write loses only its own unit. It is reported (`WRITE_REFUSED`, naming the unit and the importer's reason) and the scope ends partial; because the image's resolution and withdrawals travel with it, nothing it would have withdrawn is. What it had marked as staged is forgotten, so the next image that names one of its shared records stages it again rather than pointing at a record that never landed. A scanner that stops partway (a response the committed contract does not describe) keeps the writes made before the stop, and the report says how many (`RUN_STOPPED`); a write that partly landed before the stop is counted there too, so a run that left rows on the grid never reports `NOTHING_WRITTEN`.

This is the shape the parallel-import call (`req-tap-cares-collector-parallel`, not yet built) needs. When it lands, the images go in waves (owner ruling Q53a): a wave's new shared records first, then its image documents in one parallel call, with the worker count sized from a real run (Q53b).

**The batch size.** A batch is applied whole or not at all. A single write over `limits.max_batch_rows` (a very large image's SBOM) is split: nodes first, then edges, with each edge naming its ends by natural key so it resolves against what an earlier batch wrote. The cost is stated: a failure partway leaves that write's earlier batches on the grid.

**A split write that partly lands.** The batches of a split write are sent one at a time, in order, and the first refusal stops the write: no later batch is sent. They are not sent as one document, because the importer applies every batch of a document that passes its checks, including one that follows a failed batch. The rows that close something by absence (a withdrawn finding or VEX annotation, a superseded policy verdict, the neutral finding leaving the open set) are the last batches, after every node and edge the write read, and an edge with an end on one of them follows them. So nothing is withdrawn or superseded unless everything the write read has landed. A batch counts as landed only when the importer says it committed. The run then says what happened (`WRITE_PARTLY_LANDED`, with the batches landed, the rows landed by type, and how many closing rows landed):

- refused before the closing rows: the unit is listed as not read with "refused partway" and the batches that landed, nothing of it was withdrawn, and the run's counts leave it out. The rows that landed stay on the grid. For an image it is also counted in `images_partly_written`;
- refused within the closing rows: an image counts as read, the run counts only the withdrawals and supersessions that landed, and `resolution:<digest>` (or `withdrawal:<digest>` for a withdrawal write) is listed with how many of them were written.

The run's counts (`findings`, `images_read`, `sboms` and the rest) count whole writes; a partly landed unit's rows are reported on its own line.

All three settings are on the scan run's recorded settings.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-limits-1 | The Cap Is The Operator's | Implemented | The client reads a body up to `limits.max_response_mib` and refuses a larger one. | |
| req-anchore-limits-2 | Strict Limits | Implemented | The schema refuses a missing limit, a value out of range, a non-integer, any null, a `run_time` that is not one of its two choices (an unknown `kind`, `minutes` missing, out of range or not an integer, or `minutes` beside `unlimited`), and an unknown key under `limits`, which includes the retired `max_run_minutes`. | |
| req-anchore-limits-3 | No New Image Past The Limit | Implemented | Once the minutes `limits.run_time` states have passed since the run's first request, no further image is requested; each is recorded as not read naming the limit, and what was read is written. | |
| req-anchore-limits-4 | Out Of Time Resolves Nothing | Implemented | A finding of an image the limit left unread stays in its prior state, and the inventory steps that read further are recorded as not read, not skipped silently. | |
| req-anchore-limits-5 | No Time Limit When Stated | Implemented | With `limits.run_time` `{"kind": "unlimited"}`, elapsed time is never a reason an image is not read. | |
| req-anchore-limits-6 | Limits Are Recorded | Implemented | The scan run's settings carry both limits as they applied. | |
| req-anchore-limits-7 | A Large Write Is Several Batches | Implemented | A write with more rows than `limits.max_batch_rows` is several batches, sent one at a time in order until one is refused: the nodes in batches of that size, then the edges, each edge end that named a node by batch reference rewritten to name it by natural key, then the rows that close something by absence and the edges on them. A write that fits is one batch. If any such node's key cannot be stated the write is one batch and a warning says why. A write that partly lands is reported as `WRITE_PARTLY_LANDED` with what landed; no closing row lands unless every batch before the closing rows did, and the run counts only the closing rows that landed. | `tests/test_batching.py`, `tests/test_collector_writes.py::TestASplitWriteThatPartlyLands`. A batch is applied whole or not at all, so a split write leaves its earlier batches written if a later one fails (anchore-tap#105). |
| req-anchore-limits-8 | Drawn By Core's Form | Implemented | Core's typed run-configuration form (`tap_cares.config_form.plan`) draws every setting, with `limits.run_time` as a choice of its two kinds, and carries a configuration of either kind through a save. | `tests/test_collector_limits.py::TestDrawnByCore` |
| req-anchore-limits-9 | One Write Per Image | Implemented | Each image read is its own `ctx.submit_grift` call, made in image-list order before the next image is applied (and, with `limits.max_concurrent_requests` at 1, before it is read), and the run ends with a write of the running inventory (when there is one), then one of the scanner and the run record, so a refused inventory write does not take the run record with it. An edge end naming an earlier write's node by ref is renamed by that node's natural key; a record an earlier write created and a later image changes is sent again whole. A refused write is reported as `WRITE_REFUSED`, ends the scope partial, writes nothing it held, and leaves the next image to stage the shared records it held; a scanner that stops partway keeps its earlier writes and says how many, and reports `RUN_STOPPED` whenever any batch landed. | Owner ruling Q52a/b (2026-12-05). `tests/test_collector_writes.py`, `tests/test_batching.py::TestCarry` |
| req-anchore-limits-10 | Requests Open At Once | Implemented | While a run reads images it has at most `limits.max_concurrent_requests` requests open at once, and reaches that many when there are that many images to read; at 1 nothing is read ahead. Each worker thread reads through a client of its own. | `tests/test_collector_concurrency.py::TestRequestsOpenAtOnce` |
| req-anchore-limits-11 | Four When Left Out, No Upper Bound | Implemented | `limits.max_concurrent_requests` is optional and is 4 when left out; any integer of 1 or more is accepted and anything else is refused; the scan run's settings carry the number that applied; a run configuration at version 5 runs at version 6 unchanged. | Owner ruling, 2027-01-01. `tests/test_collector_concurrency.py::TestTheSetting`, `tests/test_collector_limits.py::TestConfigurationMigrations` |
| req-anchore-limits-12 | The Same Run At Any Number | Implemented | A run makes the same requests, and records the same scopes read and not read in the same order and the same findings, at `limits.max_concurrent_requests` 1 and at 4; no read of an image read ahead is left for the run's thread to make. | `tests/test_collector_concurrency.py::TestTheSameRunAtAnyNumber` |
| req-anchore-limits-13 | Started Before The Limit Is Finished | Implemented | With `limits.max_concurrent_requests` above 1, an image whose reads started before `limits.run_time` passed is read whole and written after it; an image not started is recorded as not read naming the limit and is never requested. | `tests/test_collector_concurrency.py::TestTheTimeLimitWhileReadingAhead` |
| req-anchore-limits-14 | Refusals Are Counted, Not Paced | Implemented | A request answered 429 is retried as before, and a run that met any reports their count and the number in force as `REQUESTS_THROTTLED`; a run that met none says nothing. A scanner stopped while images are read ahead keeps its earlier writes, leaves no worker thread running, and starts no further image. | `tests/test_collector_concurrency.py::TestRefusedAsTooMany`, `::TestAStopWhileReadingAhead` |

### The Trial Observation Command
----
RID: `req-anchore-observe`

Status: `Proposed`

An instrument for the first sessions against a real instance, and for any later one: it reads an instance through the read-only client in a fixed order, records every raw response locally, and prints which of the open questions in the differences ledger the responses answered. It is not the collector and writes nothing to the grid. It exists so that shapes are observed before they are parsed.

#### Implementation

`tap_plugin/anchore/observe.py`, run as `python -m tap_plugin.anchore.observe --list` to see the envelopes and `--key <key> --settings <file>` to observe one, where the file holds a run configuration's settings (`schemas/examples/anchore.settings.example.json`), because the account is a setting and not the envelope's (`--dry-run` prints the plan and sends nothing and needs no settings). It uses `credential.discover` and `client.ReadOnlyClient`, and takes every path from `contract/consumed.json` plus the instance's own `/openapi.json`. The order is: `/account` with and without the account header, the probe reads, the instance's spec compared with the committed extract by the same reducer, the first page of images and one sampled image's findings, SBOMs, VEX, annotations, each metadata type the image lists except a Dockerfile (printed as key names and nesting only, with whether a source-repository label key is present; owner A7, 2026-12-05) and policy check, then sources, application versions and the inventory lists. A response is saved as one JSON file with its status, the headers that cannot carry a credential, the names (never the values) of the request headers, and the body, under a private directory in the home directory outside any repository; the report prints shapes, counts and statuses, never a body, a credential, or an account or image name. A step whose prerequisite is missing, or whose operation needs a parameter the command cannot know, is recorded as *not read* with the reason. Recordings are never committed; a fixture is committed only after the operator has reviewed a trimmed copy.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-observe-1 | Only The Consumed List | Proposed | Every request is a GET to a path in the consumed list or the instance's spec; a path outside it is refused before any request. | Excluded endpoints stay unreachable. |
| req-anchore-observe-2 | Local And Private | Proposed | Recordings are written under a directory outside any repository with owner-only permissions, and nothing is written to the grid. | The repository is public. |
| req-anchore-observe-3 | Nothing Sensitive Printed Or Saved | Proposed | The report and the recordings contain no credential in any form, and the report contains no body, account name or image name; `--list` shows an envelope's key, scheme and base URL only. Text that came from an instance is stripped of non-printable characters and bounded before it is printed, so a hostile instance cannot inject terminal control sequences. A credential an instance echoes back, in any form this client sends it in (the secret, its Basic header exactly as `requests` encodes it and as UTF-8, its Bearer header), is replaced before anything is saved and the count is reported; a transformed copy cannot be recognised and is not covered. A credential with characters an HTTP header cannot carry (outside Latin-1) is refused at load. The configured account name, where it stands alone in text an instance supplied, is masked in the printed report. A failed read prints its class of failure, never the path or identifier. | Header names are recorded, never credential-bearing values. |
| req-anchore-observe-4 | Not Read Is Recorded | Proposed | A step with a missing prerequisite or an unknowable required parameter is recorded as not read with the reason, never as empty. | Three states. |
| req-anchore-observe-5 | Dry Run Sends Nothing | Proposed | `--dry-run` and `--list` send no request. | |
| req-anchore-observe-6 | Every Consumed Operation Is Accounted For | Proposed | Each operation in the consumed list appears in the report as read or as not read, so an operation no step requests is visible; a broken response, including a malformed stream, is recorded as a failed read and the observation continues. | Coverage must not shrink silently. |
| req-anchore-observe-7 | Image Metadata As Key Names Only | Implemented | Each metadata type the sampled image lists is fetched, except a Dockerfile, which is recorded as not read (retrieved file content); the report prints each type's key names and nesting, with every value replaced by its type, decodes a base64 or JSON-text `metadata` field the same way, and says which of the source-repository label keys are present. No value reaches the report. | Owner A7 (2026-12-05). `tests/test_anchore_observe.py::TestImageMetadata`. The field procedure is `docs/remote-testing.md`. |

### Probe And Provenance
----
RID: `req-anchore-probe`

Status: `In Development`

Before reading data, the collector asks the instance what it is and how fresh its data is, and records the answer on the scan run, so a finding can be judged against the data behind it.

#### Implementation

Reads `GET /account` first (documented: it returns the account of the authenticated user, with the configured `x-anchore-account` applied), and the run requires the returned account name to equal the configured `account`; a mismatch, or a failure to read it, ends the run before any scope is read (`req-anchore-probe-4`). Then reads `GET /status`, `GET /system` and `GET /system/feeds` (documented in the OpenAPI file; the hosted service may restrict the admin surface, which is why each is optional). Recorded on the scan run: the base URL host, the reported version, and the feed names with their last-sync times, each `null` when the instance did not answer. A feed older than a configured age records a warning on the run, and findings from it are still written, with the age visible.

**Build state.** The probe is built as a function over the read-only client (`collectors/anchore_collector/probe.py`): it reads the manifest's probe sources in order, stops with no other read when `/account` cannot be read or names a different account, and records each optional read as read or *not read* with a reason (refused, not offered, failed after retries, not JSON), never as empty. The version is taken from `/status` only when it is a string. Feed freshness is computed from each group's `last_sync` (a feed with no groups from `last_full_sync`; both documented, neither observed); a group with no observed sync is neither stale nor fresh. The collector (`collectors/anchore_collector/collector.py`) calls it before anything else, records its results on the scan run (`reported_version`, `status`, `feeds`, and each unread probe source in `scopes_not_read`), and raises a warning for a feed group last synced more than two days ago; that age is a constant in the collector, not a setting, because no envelope setting exists. Not yet built: the configurable age, and the host of the base URL.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-probe-1 | Probe Before Data | Proposed | The probe runs before any scope is read, and its results are on the scan run. | |
| req-anchore-probe-2 | A Refused Probe Is Null | Proposed | A probe call the instance refuses or does not offer leaves its field `null` and the run continues. | The hosted service's admin surface is unknown. |
| req-anchore-probe-3 | Stale Feed Is Visible | Proposed | A feed older than the configured age is recorded on the run as a warning with its age; it does not silently pass. | |
| req-anchore-probe-4 | Effective Account Verified | Proposed | The account returned by `GET /account` must equal the configured `account` before any scope is read; otherwise the run is an error and writes nothing. | Whether the header is honoured, ignored or rejected for a non-admin credential is unobserved; the trial settles it with account A's credential and account B configured. |

### Per-Run Schema Self-Test
----
RID: `req-anchore-selftest`

Status: `In Development`

At the start of every run the collector fetches the configured instance's own OpenAPI file, reduces it to the same extract format as the committed one, compares only what the plugin consumes, and either stops with an error or continues with a recorded warning. This catches a hosted or on-prem instance that differs from the version the extract came from, which the scheduled CI check on the vendor's public file cannot see.

#### Implementation

The instance serves its spec at `/v2/openapi.json` (documented in Anchore's API docs; not yet observed on the hosted service). The same reducer that builds the committed extract (`req-anchore-contract-extract`) runs on it. The comparison classifies each difference:

- **Error and stop, with no data written:** a path the plugin cannot work without is gone (the per-image vulnerability or SBOM read); a field the parser requires is removed or changes type; a new required parameter appears that the client does not send; or the credential can read neither the spec nor the data.
- **Warn and continue, recorded on the scan run:** a whole scope is unavailable (for example the application family on an older on-prem install), recorded as *not read*; a field read optionally disappears; a new enum value the parser does not know appears; the instance version differs from the extract's.
- **Pass:** only additive changes the plugin does not read.
- **Build state.** The comparison is built as a pure function (`collectors/anchore_collector/selftest.py`) over the committed extract, the instance's reduced description and the collector manifest (`manifest.json`, which lists each source, whether it is required, and the response fields the parser needs or merely reads); a manifest that names a path or field the extract lacks is refused at load. Also built: fetching the instance's own file and reducing it with the committed extract's reducer (`collectors/anchore_collector/gate.py`), the previous-run rule (`-4`: an unserved description is a warning the first time and an error once the scanner has recorded it as served, and is never a pass), and the per-response check against the committed shapes (`validate.py`, `-6`). The collector calls them: the self-test runs after the probe and before any image is read, its verdict and detail are on the scan run, an error verdict skips that scanner with nothing written, and the previous run's fact is read from the scanner's latest finished scan run. Responses are validated before they are decomposed; the image list (a required source) and any vulnerability response that is not in the committed shape stop that scanner with nothing written (`-6`), while a single image whose request failed or timed out is recorded as not read and its findings are left as they were.
- **Spec not served:** the self-test cannot run, and that is never recorded as passed. If the scanner's previous run recorded the spec as served, its absence now is error-class (a gate that can be bypassed by not answering is not a gate). If the previous run did not record it as served, or there was no previous run, the run warns and continues, but only because every response is independently validated against the extract's response schemas before any node is written (`req-anchore-selftest-6`); the unvalidated path does not exist.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-selftest-1 | Runs First | Proposed | The self-test completes before any scope is read, and its verdict is on the scan run. | |
| req-anchore-selftest-2 | Error Stops Without Writing | Proposed | An error-class difference ends the run before any node is written. | |
| req-anchore-selftest-3 | Warn Marks The Scope Not Read | Proposed | A warn-class difference that removes a scope records that scope as not read and leaves its prior findings untouched. | Ties to `req-anchore-states`. |
| req-anchore-selftest-4 | Absent Spec Is Not A Pass | Proposed | If the instance does not serve its spec, the self-test is recorded as not run, never as passed; the run errors if the scanner's previous run recorded the spec as served, and otherwise warns and continues. | The previous-run fact is a property of the scanner node. |
| req-anchore-selftest-5 | Same Reducer As The Committed Extract | Proposed | The committed extract and the live comparison come from one reducer, so a difference is never an artifact of two code paths. | |
| req-anchore-selftest-6 | Responses Validated Regardless | Proposed | Every response is validated against the extract's response schema before any node is written, with or without a self-test; a required scope that fails validation is an error, and an optional scope is recorded as not read. | Closes the gap an unserved spec would otherwise leave. |

### Contract Extract And Offline Tests
----
RID: `req-anchore-contract-extract`

Status: `Proposed`

A committed extract of the part of Anchore's OpenAPI file this plugin consumes, produced by a script and never typed, and tests that check the client and parser against it with no network. The plugin's `ci` boot record deliberately excludes network access, so nothing in the normal suite calls Anchore.

#### Implementation

`tap_plugin/anchore/contract/extract.json` with a `description` on the top level and every entry, produced by `tap_plugin/anchore/contract/reduce.py` from an OpenAPI file and the operations named in `contract/consumed.json`: the consumed paths, their methods and parameters, and the 2xx response schemas they reference, resolved in full (every field Anchore returns, since the plugin stores Anchore's fields as returned). Documentation-only keys (descriptions, examples, titles, vendor notes) are not part of the extract, so a reworded sentence is not drift. Defaults and value constraints are part of it, since a changed default changes what a client that omits a parameter receives. A consumed entry may list `never_request` values (the generic `content/{content_type}` routes carry `files`, which the vendor's schema allows and the plugin must never send); the extract carries the list for the client to read. `contract/build.py` regenerates it and `--check` tests it; the committed source copy is `tests/vendor/openapi-2.20.0.json`, with `provenance.json` beside it recording the vendor URL, the fetch date and the hashes of the vendor's YAML and of the converted copy. The source is Anchore's published file (documented version 2.20.0). Recorded responses from the trial instance, once they exist, are committed as fixtures beside it and replace assumed shapes. The reducer takes the OpenAPI file as data and never executes anything from it. It is also the one component that parses a document supplied by a remote host (the vendor's published file in CI, an instance's own spec in the per-run self-test), so it is bounded: it resolves only local `#/...` references, rejects any `$ref` that names a URL or a file, refuses a document over a fixed size or nesting depth, detects reference cycles instead of following them, and performs no network or file access of its own.

**Observed differences.** The vendor's file is not always what an instance returns. Two kinds have been seen on a real instance (2026-11-10): a field declared as a string, number or boolean returned as null, and an identifier returned under another name. Each is recorded as an `observed` entry on its operation in `consumed.json`, with where it was seen, and the reducer applies it. The extract stays generated and says which lines are the vendor's and which are observed. A pod's `node_id` may be null (an unscheduled pod). Twelve further fields are marked as allowed to be null: on the image list and image detail, `analysis_status_detail[].source.enterprise_version`, `.host_id` and `.service_name`, and `image_content.metadata.arch`, `.distro`, `.distro_version`, `.extended_support`, `.image_size` and `.layer_count`; on the image and source vulnerability lists, `annotation_status`, `annotation_uuid` and `suggested_fix_version`. The Kubernetes namespace and node lists accept `id` in place of `uid`, and the node and pod lists are checked under `nodes` and `pods` as well as the `namespaces` key the file gives them. Before this, one such null in a vulnerability response stopped the scanner with nothing written, as the fail-closed rule requires for a shape the contract does not describe.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-contract-extract-1 | Generated, Not Typed | Proposed | The extract is the output of the reducer from an OpenAPI file; a test regenerates it from a committed copy of the source and compares. | |
| req-anchore-contract-extract-2 | No Network In The Suite | Proposed | The plugin's tests open no socket; the client is exercised against recorded fixtures. | |
| req-anchore-contract-extract-3 | Described Data | Proposed | The extract has a JSON Schema and a `description` on its top level and each entry. | Repository rule for structured data files. |
| req-anchore-contract-extract-4 | Reducer Is Bounded | Proposed | The reducer rejects a remote or file `$ref`, a recursive reference, and a document over its size or depth limit, each without any secondary I/O; tests feed it each case. | The reducer reads a document from a source the plugin does not control. |
| req-anchore-contract-extract-5 | Observed Differences Are Listed, Not Hand-Edited | Implemented | Where a real instance returns something the vendor's file does not describe, the difference is an `observed` entry on that operation in `consumed.json`: `nullable`, a list of response field paths that may be null, and `either`, pairs of a declared field and the other name the instance returns it under. The reducer applies them to that operation's 2xx response schemas and copies the entry into the extract. A path that does not resolve is a reducer error. Nothing else is widened: a null in a field not listed is still refused. | `tests/test_contract_observed.py`. The drift check and the per-run self-test reduce with the same list, so an override is neither drift nor a self-test difference. |

### Scheduled Drift Check
----
RID: `req-anchore-drift-ci`

Status: `Proposed`

A scheduled GitHub workflow fetches Anchore's published OpenAPI file, reduces it with the same reducer, compares it with the committed extract, and fails when what the plugin consumes has changed. It follows the nightly-workflow pattern the organisation's other plugin repositories use. It installs no package: the vendor's YAML is converted to JSON with the Ruby Psych loader on the runner image, with aliases off, and `contract/drift.py` (standard library only) does the comparison against the committed source copy and extract, reading the fresh file on standard input and writing its summary to standard output. Operations outside the consumed set are reduced by the same reducer, so an added or removed operation, a version change, and a changed parameter or response schema are all listed.

#### Implementation

`.github/workflows/anchore-drift.yml`, scheduled, with read-only permissions (`contents: read`) and no write token: the failing run is the signal, and no issue is opened. It compares only consumed paths and schemas; other changes in the published file are listed in the run summary and do not fail it. It watches the vendor's public file only, not an instance (instances are the self-test's job, and checking one from CI would need a credential in CI). The fetch needs outbound access to Anchore's documentation host; CI egress is unrestricted today and an allowlist entry is needed if that changes.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-drift-ci-1 | Fails On Consumed Drift | Proposed | A change to a consumed path, method, parameter or response field fails the run. | |
| req-anchore-drift-ci-2 | Reports Other Changes Without Failing | Proposed | A change outside the extract is listed in the run summary and does not fail. | |
| req-anchore-drift-ci-3 | Read-Only Permissions | Proposed | The workflow grants `contents: read` and nothing else, and opens no issue. | The workflow only fails. |
| req-anchore-drift-ci-4 | Lands With The Extract | Proposed | The workflow is added with the contract extract it compares against. | A workflow with no extract to read would fail from its first run. |

### Three States And Resolution
----
RID: `req-anchore-states`

Status: `Proposed`

How the collector records absence. Every place absence can occur has three outcomes, and the plugin keeps them apart.

#### Implementation

A scope the instance does not offer, a call that failed after its retries, an image whose analysis is not complete, and an inventory image with no analysis results are each recorded as *not read* on the scan run (with the reason), never as zero findings. A field nothing observed is `null`; an observed-empty list is `[]`. A finding closes only when its target was read successfully in this run and no longer appears; a target not read keeps whatever it had. Nothing is deleted: a finding no longer reported is `withdrawn`, and a returning one is reopened, as `grype-tap` does. The Anchore-specific nodes carry a `state` of `current` or `withdrawn` (null when never observed) for the same reason: Anchore removing an annotation or a version is information, and the grid keeps it.

**Withdrawn, not resolved.** A finding absent from a successful read of its image is `withdrawn`, with `withdrawal_reason` `not_returned` and `withdrawn_at` the start of the run that saw it gone; its neutral finding becomes `withdrawn` with the same reason and time (`req-compliance-core-finding-status`). It is never `resolved`. `resolved` means the producer reported a fix, and Anchore reports none: an image digest does not change, so a finding leaves the read because Anchore's vulnerability data changed, not because the image was remediated, and a consumer that reports dispositions must not count it as a remediation. A withdrawn finding that a later read reports again is `current` again (its neutral finding `open`), with its reason and time cleared. Findings earlier versions stored as `resolved` are left as they are; a reload clears them if the owner wants.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-states-1 | Not Read Is Not Clean | Proposed | A scope or image not read in a run withdraws no finding and is listed as not read on the run. | |
| req-anchore-states-2 | Null Is Unobserved | Proposed | A field the response did not carry is `null`, never `""`, `0` or `false`. | |
| req-anchore-states-3 | Resolve Only What Was Read | Proposed | A finding is withdrawn only when its target was read successfully by the same scanner and that scanner no longer reports it. The two exceptions are a run with reconcile authority withdrawing the findings of an image that stopped running or that Anchore no longer holds, each on its own evidence (`req-anchore-withdrawal`). | |
| req-anchore-states-4 | Unanalysed Image Has No Verdict | Proposed | An image in Anchore's inventory with no analysis results is recorded as having no verdict, not as clean. | Anchore's ECS page states such images "never gain vulnerability or policy results". |
| req-anchore-states-5 | Withdrawn, Not Deleted | Proposed | An Anchore-specific node that is an assertion or a structure (an annotation, an application, version or asset) and that a successful read of its scope no longer reports is marked `withdrawn` with the run that saw it gone, never deleted; a scope not read leaves its nodes `current` as they were. A consumer must not treat a withdrawn node as asserted. Runtime-observation nodes (`anchore_runtime_image`) are the exception and are never withdrawn: their absence can be expiry or an agent outage, so they carry `last_seen` only (`req-anchore-inventory-3`). | Absence is evidence only for the scope that was read. |
| req-anchore-states-6 | Absence Is Withdrawn, Not Resolved | Implemented | A finding absent from a successful read of its image is written `withdrawn`, `withdrawal_reason` `not_returned`, `withdrawn_at` the run's start, and its neutral finding `withdrawn` with the same reason and time; never `resolved`. A withdrawn finding reported again is `current` (neutral `open`) with its reason and time cleared. The guards are unchanged: a read with an entry that could not be stored, a run with identity drift, and a will-not-fix finding under `vendor_only` true withdraw nothing. | `tests/test_collector_run.py::TestLaterRuns::test_a_finding_a_successful_read_no_longer_reports_is_withdrawn_not_deleted`, `::test_a_withdrawn_finding_reported_again_is_current_again`; `tests/test_collector_neutral.py::TestWritten::test_a_finding_no_longer_returned_withdraws_its_neutral_finding`; `tests/test_collector_vendor_only.py`. compliance_core 0.9.7 or later. |

### Withdrawal When An Image Stops Running Or Leaves Anchore
----
RID: `req-anchore-withdrawal`

Status: `Implemented`

A finding stays `current` until something says otherwise. Until this requirement the only thing that could was a successful read of the finding's own image (`req-anchore-states-6`). So the findings of an image that was scaled to zero, or deleted from Anchore, stayed `current` for ever: nothing read that image again. This requirement adds the two cases, each on its own evidence, and both only for a run that core says may retire.

#### Implementation

**The gate.** Both reasons run only when the run has reconcile authority, which core decides from the collector's switch and the run configuration's `reconcile_authority` and hands the run through its context (`req-tap-cares-runconfig-reconcile`). The collector reads `ctx.reconcile_authority` and `ctx.reconcile_budget` and nothing else: it never reads either switch from a node and never names the run's stamp. With authority off the run withdraws nothing for either reason, probes nothing, and says so (`WITHDRAWALS_HELD`). `not_returned` (`req-anchore-states-6`) is not gated: it rests on a read of the image itself and is unchanged.

**`not_running`.** With `scope.running_only` true, after the images are read: a listed image that holds current findings, is in this configuration's repositories (`req-anchore-scope-8`), and is not in the run's running selection has those findings withdrawn, `withdrawal_reason` `not_running`, `withdrawn_at` the run's start. Nothing is probed and no budget is spent: the inventory the run read is the evidence. A later run that selects the image as running reads it, and its findings are `current` again, by the write every image read already makes. With `running_only` false this reason is not considered.

*The accepted flip on a shared scanner.* Findings are keyed by the scanner (instance and account), not by the run configuration. If a running-only configuration and a whole-estate configuration read the same scanner with overlapping repositories, an image that is not running is withdrawn by the first and made current again by the second, on every pair of runs. That is accepted: each write is true to what its run observed, the history holds both, and the remedy is the operator's, by giving the two configurations repositories that do not overlap or by leaving `reconcile_authority` off on one.

**`target_not_returned`.** For an image that holds current findings and that the image list no longer returns, where the image is in this configuration's scope (below): one `GET /images/{image_digest}`. A 404 withdraws its findings, `withdrawal_reason` `target_not_returned`. Any other outcome changes nothing and is counted as inconclusive: a 200 (Anchore holds it, whichever digest the record names), 401, 403, 429, any other status, no response, or a body the committed contract does not describe. The verdict is derived by core's probe table (`tap_grid.falsifiers.classify`). Each probe spends one unit of `ctx.reconcile_budget`; when the budget is spent, probing stops and each remaining image is counted as not probed for budget. A budget of 0 probes nothing. The plugin sets no default and no cap of its own. If the instance does not offer the read (the self-test, `req-anchore-selftest-3`), nothing is probed. This applies with `running_only` true or false.

**Withdraw nothing when.** Neither reason withdraws anything in a run that drifted identity (`req-anchore-connection-7`) or reached its time limit (`req-anchore-limits-4`); a run that is stopped or fails before this step never reaches it. `not_running` also withdraws nothing when the runtime inventory was not read, when the ECS container list was not read, and when the inventory was read but the running selection is empty. An empty selection is unknown, not none: it is what an inventory agent that stopped reporting looks like once its records pass the freshness window, and the run says so. A withdrawal is one write per image (`req-anchore-limits-9`); if it is refused the findings stay as they were and the image is listed under `withdrawal:<digest>` in `scopes_not_read`.

**Scope of a held image.** A configuration never withdraws outside its own scope. For a listed image the test is the repository filter against the image as listed. For an image that left the list it is the same filter against the tags on the stored `anchore_image` record (`req-anchore-image`). An image with no stored record cannot be placed, so it is counted and left alone.

**What a run says.** One `WITHDRAWALS` line per run (`req-anchore-run-report`). Each image that left the list and was not withdrawn is listed in `scopes_not_read` under `image:<digest>` with why: out of scope or authority off (the unchanged text), no record of its tags, not probed for budget or time, or the probe's verdict.

**Dependencies.** `compliance_core`'s withdrawal reason is an open list (`req-compliance-core-finding-status-4`); `target_not_returned` is one of its conventional values and `not_running` is this plugin's own. No `compliance_core` change is needed.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-withdrawal-1 | Gated On The Run's Authority | Implemented | Without `ctx.reconcile_authority` a run withdraws nothing as `not_running` or `target_not_returned`, makes no probe, and reports `WITHDRAWALS_HELD` with the reason. `not_returned` is not gated. | `tests/test_collector_withdrawal.py`. |
| req-anchore-withdrawal-2 | Not Running | Implemented | With `running_only` true and authority, the current findings of a listed image in the configuration's repositories that the running selection leaves out are withdrawn, reason `not_running`, with no probe and no budget spent; a later run that reads the image running makes them `current` again. | |
| req-anchore-withdrawal-3 | No Longer Held By Anchore | Implemented | With authority, an in-scope image that left the image list is read once; only a 404 withdraws its findings, reason `target_not_returned`. Each probe spends one unit of the run's reconcile budget, probing stops when it is spent, and 0 probes nothing. Every other answer changes nothing and is counted. | `tests/test_image_probe.py` runs core's four falsifier cases. |
| req-anchore-withdrawal-4 | Missing Evidence Withdraws Nothing | Implemented | Identity drift and the time limit stop both reasons. An inventory not read, an ECS container list not read, and an empty running selection stop `not_running`, and the run says which. A refused withdrawal write leaves the findings as they were and is listed. | |
| req-anchore-withdrawal-5 | Only Its Own Scope | Implemented | An image outside the configuration's repositories is never withdrawn and never probed; an image that left the list with no stored record is counted and left alone. | |

### Malware Scan Results
----
RID: `req-anchore-malware`

Status: `Implemented`

Anchore can run a malware scanner over an image when it analyzes it, and returns what the scanner matched at `GET /images/{image_digest}/content/malware`. Until this requirement the collector did not read it, so the grid could not say whether an image had been scanned for malware or what was found. The read is one more per image read. It has no setting: it is made for every image the run reads.

Two things come from it and they are kept apart. The first is whether a scan ran at all, which is a fact about Anchore's analysis of the image and goes on `anchore_image`. The second is each match, which is a finding of its own type. A vulnerability finding and a malware finding are different assertions with different keys, so they are different types.

#### Implementation

**The response.** The committed vendor file gives the body as `content`, a list with one entry per malware scanner. Each entry has `enabled`, `scanner`, `findings` (each a `path` and a `signature`) and `metadata`. Nothing is read from `metadata`. The shape is documented and not yet observed on a real instance.

**Whether the scan ran.** `anchore_image.malware_scan_status` takes one of three values from the read:

- `ran`: at least one entry says `enabled` is true, and every entry says true or false.
- `not_enabled`: there is at least one entry and every entry says `enabled` is false.
- `unknown`: the read answered and did not say: no entry, or an entry with no `enabled`.

Only `ran` says the image was scanned. `unknown` and `not_enabled` are never clean, and the status is never worked out from an empty `findings` list or from `metadata`. `malware_scanners` holds the names of the scanners the read reports as enabled, and `malware_last_read_run_id` the run whose read set the two. A run whose malware read fails, or that does not reach it, sends none of the three, so the record keeps what the last answering read said and names that run. All three are null until a run has read the image's malware result.

**The finding.** `anchore_malware_finding` (`anchore.area: finding`): one per match. Its key is `(scanner_key, image_digest, match_key)` and never the run, where `match_key` is the sha256 of the compact JSON array `[file_path, signature]`. The digest keeps the key a fixed length whatever the path holds, the same reason `anchore_finding` has `package_key`; the model refuses a `match_key` that is not the one its two columns derive. `file_path` and `signature` are stored whole and as returned, with `malware_scanner` (the entry's `scanner`) and `record` (the finding entry as returned). A match listed twice in one read is one finding. An entry with no usable path or signature is not stored, and every read that discards one lists the image under `malware-resolution:<digest>` on the scan run, whether or not anything was held.

**The file.** The path is also a node: `computing_core`'s file, keyed `(contained_in, file_path)`, where `contained_in` is the canonical reference of the image host for the digest (`computing_core.references.runner_ref`). The image host and not `anchore_image` is the container, because `anchore_image` is keyed under a scanner: two scanners reading one image must meet on one file. `LOCATED_IN_FILE__anchore` joins the finding to the file, and `computing_core`'s `CONTAINS_FILE` joins the image host to it for navigation. The file carries its two identity fields and nothing guessed. `computing_core`'s `file_path` holds 1024 characters; a longer path gets no file node and no link, is listed in `scopes_not_read` under `malware-file:<digest>:<match_key>`, and is never cut short, because a cut path names another file. A digest that is not a plain sha256 digest names no image host, so its findings have no file either. The finding keeps its whole path in every case.

**The neutral finding.** Each malware finding has a `compliance_core__compliance_finding` beside it, joined by `DETAILS_COMPLIANCE_FINDING__anchore`, carried by the image host and found on it (`req-anchore-neutral`). Its `source_key` is a digest of the word `malware` and the finding's three key values. `compliance_core`'s finding has no field that says what kind of finding it is, so none is written: the name and summary say it in words, and the kind is read through the edge to `anchore_malware_finding`. It concerns no vulnerability record.

**What ends a finding.** The type declares `ENDED_BY = "producer"`: this collector ends it from its own reads, and reconcile never proposes it. Two things end one, and both write `withdrawn`, never `resolved`, for the reason `req-anchore-states-6` gives: an image digest does not change, so a match that left a read left because Anchore's data changed, and Anchore did not say the file was cleaned.

- `not_returned`: a later malware read of the image whose status is `ran` no longer lists the match, and the finding's own scanner is among the scanners that read reports as enabled. A finding stored with no scanner name is never withdrawn this way, because no scanner that ran can be shown to be its own. A finding keeps a scanner name only while one scanner alone has asserted it: a match that two scanners list in one read, or that a read lists under a scanner other than the one the current finding holds, is stored with no scanner name, since a later read may re-check only one of them. A read whose status is `not_enabled` or `unknown`, a read that does not name the finding's scanner as enabled, a read with an entry that could not be stored or a scanner entry with no `findings` list, a failed read, and a run with identity drift end nothing; each is listed in `scopes_not_read` under `malware-resolution:<digest>` or `malware:<digest>` with why.
- `not_running` and `target_not_returned`: the image left the running selection or Anchore (`req-anchore-withdrawal`). Its malware findings are withdrawn in the same write as its vulnerability findings, under the same gate. An image that holds only malware findings is an image to withdraw like any other.

A match reported again after it was withdrawn is `current` again. The neutral finding follows its own. The file node is never ended by this collector: the match ending does not say the file is gone.

**What a run says.** One `MALWARE_FINDINGS` line when there is anything to say: findings read, images whose scan ran, file records written, findings with no file, findings withdrawn, and held findings left alone because the read did not say their scanner ran. A malware read that did not return a usable answer is a `MALWARE_NOT_READ` shortfall and the scope ends partial, like an ancestor, policy or VEX read (`req-anchore-run-report-2`). The run counts `malware_findings` and `malware_withdrawn`.

**Dependencies.** `computing_core` 0.18.0 for the keyed file. tap 0.10.0 for `ENDED_BY`.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-malware-1 | Whether The Scan Ran | Implemented | `anchore_image.malware_scan_status` is `ran`, `not_enabled` or `unknown` from the entries' `enabled` alone, never from `metadata` or an empty findings list; a failed read keeps the held status and the run that set it, lists `malware:<digest>` as not read and ends the scope partial. | `tests/test_collector_malware.py`. |
| req-anchore-malware-2 | One Finding Per Match | Implemented | Each listed match is one `anchore_malware_finding` keyed `(scanner_key, image_digest, match_key)`, with its path, signature, scanner and entry as returned; the same match in two runs is one node; an entry with no usable path or signature is not stored. | |
| req-anchore-malware-3 | The File Node | Implemented | The path is a `computing_core` file keyed by the image host's reference and the path; the same path in two images is two files; a path longer than the file holds has no file node, is listed as not read and is kept whole on the finding. | |
| req-anchore-malware-4 | What Ends A Finding | Implemented | Only a read whose status is `ran`, naming the finding's scanner as enabled, withdraws an absent match (`not_returned`); `not_enabled`, `unknown`, an unstorable entry, a scanner entry with no findings list and a failed read end nothing and say so; a finding with no scanner name is never ended by absence, and a match more than one scanner has asserted keeps no name; an image that stops running or leaves Anchore takes its malware findings with it; reconcile never proposes the type. | `tests/test_collector_malware.py`, `tests/test_collector_withdrawal.py`. |
| req-anchore-malware-5 | The Neutral Finding | Implemented | Each malware finding has a neutral finding beside it, joined by `DETAILS_COMPLIANCE_FINDING__anchore`, carried by and found on the image host, with no classifier field and no vulnerability record; it is withdrawn with its own. | |

### The Scope Walk
----
RID: `req-anchore-scope-walk`

Status: `Proposed`

What the collector reads, and at which scope. Anchore exposes the same kinds of facts at three scopes, and the walk reads all three.

#### Implementation

All GET, and all documented in the OpenAPI file, none observed.

- **Images** (by digest): `/images`, then per image `/vuln/{os|non-os|all}`, `/sboms/{native-json|spdx-json|cyclonedx-json}`, `/vex/{openvex|cyclonedx-json|cyclonedx-xml}`, `/vuln-annotations`, `/check` and the `/content/*` reads that carry package data.
- **Sources** (repository sources): `/sources` with `/sources/{id}/vuln` and its SBOM reads.
- **Application versions:** the `/apps/...` family (assets, packages, vulnerabilities, vulnerability annotations, policy status) and the older `/applications/...` family. Which family a given instance serves is probed and recorded; if both are served, the `/apps/...` family is preferred as the one that carries the asset concept.

The vendor's `/query/*` reads and the account-wide listings that return the same facts are not used in v0: the per-scope reads carry provenance the query forms drop. The runtime inventory has its own requirements.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-scope-walk-1 | Every Scope Walked | Proposed | Images, sources and application versions are each read when the instance offers them; one failing does not stop the others. | |
| req-anchore-scope-walk-2 | Family Is Probed | Proposed | The collector records which application path family the instance serves and reads that one. | Which is current is unknown until the trial. |
| req-anchore-scope-walk-3 | Only Extracted Paths | Proposed | The client calls only paths present in the committed extract. | A path outside it fails a test. |
| req-anchore-scope-walk-4 | Account In Every Key | Proposed | Every Anchore-specific node key begins with the scanner key (`instance_name` and account together), so two accounts on one instance never share a node, whether or not Anchore's identifiers are unique across accounts. | Uniqueness across accounts is unobserved. |
| req-anchore-scope-walk-5 | Distinct Names Are Distinct Scanners | Proposed | A different `instance_name` or account yields a different scanner key, and nothing else does; a test asserts it, and asserts the key carries no credential. | Two instances, including two on one host, must not share a scanner key, so the operator gives them different names. |

### Collection Scope
----
RID: `req-anchore-scope`

Status: `In Development`

Which images the collector reads, and which of Anchore's runtime records it turns into nodes. An Anchore account can hold far more images than are deployed, and the per-image reads (vulnerabilities, three SBOM formats) are where a run's volume comes from. The scope narrows the walk to what is running, where the operator says, and to named repositories. What is running is taken from Anchore's own runtime inventory, not derived from the grid: a container that starts between two runs of another collector would be missed, and no AWS collector sees inside an EKS cluster. Each source reports what it has seen, and the grid is where the reports meet (ruled 2026-11-09, maintainer; this replaces the grid-driven selector an earlier draft of this requirement had).

#### Implementation

**Where it is set.** The run configuration's settings (`req-anchore-run-configuration`), validated by the settings schema. They hold no secret. Before tap 0.6.0 they lived in the credential envelope, because tap had no per-run collector configuration (`unified-systems-com/tap#907`).

| setting | value | value before run configurations | meaning |
| --- | --- | --- | --- |
| `scope.running_only` | boolean | none: required | `true` reads only images Anchore's inventory reports as running; `false` reads every image on the instance that passes the repository filter. |
| `scope.aws_account_ids` | 12-digit AWS account ids | unset | Running in ECS in one of these accounts. |
| `scope.context_prefixes` | strings | unset | Running in an inventory context that begins with one of these. |
| `scope.repository_prefixes` | strings | unset | The image's registry and repository begin with one of these. Narrows the images read for findings and documents, and equally what the runtime inventory writes: a running record (inventory item, ECS container or Kubernetes container) whose `image_tag` reference does not begin with a listed prefix is not selected, so no runtime image, ECS link, ECS node or Kubernetes object is written for it. A record with no reference passes no prefix. Ruled by the maintainer 2026-11-09: what is outside the filters is not written to the grid. Whether Anchore's `image_tag` always spells the registry the way the image list does (an implicit `docker.io`) is unobserved. |
| `inventory_max_age_hours` | integer, 1 to 8760 | `24` | How recently Anchore must have seen an inventory record for it to count as running. |
| `create.kubernetes` | boolean | `true` | Write the Kubernetes objects Anchore reports (`req-anchore-inventory-kubernetes`). |
| `create.ecs` | boolean | `false` | Write `aws_core` ECS nodes the grid does not have yet (`req-anchore-shared`). |

**`scope.running_only` must be stated.** It has no default: the settings must carry `scope.running_only`, set to `true` or to `false`, and settings that do not fail validation and that configuration is not read (ruled 2026-11-09, maintainer). The two choices behave very differently, in volume and in what happens to the findings of an image that stops running, so the operator makes the choice in writing. With `true` and nothing else set, the collector reads everything Anchore reports as running. With `false` it reads every image on the instance. Before this requirement a collector with no settings read every image.

`inventory_max_age_hours` and both `create` keys are required too (`req-anchore-run-configuration-2`). The three selector lists may be absent: a list setting that is absent is not used. An empty list is refused by the schema, so "select nothing" cannot be configured by accident, and so is an unknown key.

**What counts as running.** Anchore keeps an inventory record for up to 120 days after its agent last reported it, so presence in the inventory is not evidence of running. A record counts as running when its `last_seen` is within `inventory_max_age_hours` of the run's start. The window applies on both sides: a `last_seen` slightly ahead of the run's clock is a clock that runs fast and counts, and one further ahead than the window does not, since it would otherwise count as running for as long as its date stayed in the future. A record with no `last_seen`, or one outside the window, is not running: it selects nothing, creates nothing, and is counted on the run. Anchore's ECS container records carry no `last_seen` of their own, so an ECS container takes the `last_seen` of the `/inventories` item with the same context and image digest. That is the nearest evidence there is, and it is weaker than it looks: a context and a digest do not identify a container. Where two containers in one context run the same image, one recent sighting of the image makes both count as running, including one Anchore still lists but that has stopped. Whether `/ecs-containers` keeps records of stopped containers at all is unobserved (open question 3).

**The running selectors.** `GET /inventories` lists images in use, each with an inventory type, a context, a digest and `last_seen`.

- `context_prefixes` keeps the items whose `context` begins with a listed prefix, compared as written. A prefix has no notion of a boundary: `prod-east/payments` also matches `prod-east/payments-archive`. End a prefix with the separator to stop at one (`prod-east/payments/` cannot match a context, since a context ends at the namespace, so name the cluster with its slash, `prod-east/`, or accept the namespaces that share the prefix). Anchore documents a Kubernetes context as the cluster name, a slash, and the namespace, so `prod-east/` selects one cluster and `prod-east/payments` one namespace.
- `aws_account_ids` keeps ECS containers whose ARN names a listed account. It reads `GET /ecs-containers` and takes the account from the container's `arn`, the fifth colon-separated field of every ECS ARN. It does not depend on what an ECS inventory context looks like, which the vendor's file does not say.

The two are a union. With neither set, every running record is selected. An item with no digest selects nothing and is counted.

**The repository filter.** Anchore's image record carries, per tag, a `registry` and a `repo`. An image passes when, for at least one of its tags, the registry, a slash, and the repo begin with a listed prefix, compared as written. A prefix of `123456789012.dkr.ecr.us-gov-west-1.amazonaws.com/platform/` passes every repository under that path in that registry. As with contexts, a prefix without a trailing slash also passes lookalikes: `registry/team/app` passes `registry/team/application`. With no prefixes set, every image passes.

**How they combine.**

| `running_only` | images read |
| --- | --- |
| `true` | the running selection, narrowed by the repository filter |
| `false` | every image in Anchore's list that passes the repository filter, running or not |

With `running_only` false the account and context settings do not narrow the images read, since they exist only for running records; they still decide which inventory records are written as nodes. Settings that set `running_only` false together with an account or context selector could be read as scoped when it is not, so the run says so: it lists `scope:selectors-do-not-narrow-images` in `scopes_not_read`, with the reason, on every such run.

**A selector that cannot be read selects nothing.** If an inventory read fails after its retries, the selector that needed it is recorded on the run as not read, with the reason, and selects no image. The run never widens to every image because a selector failed.

**What happens to each selected digest.** It is looked up in Anchore's image list. An analyzed image is read as today. An image Anchore has not finished analyzing is recorded as today (`req-anchore-states-4`). A digest Anchore does not hold is recorded on the run as not read, `scope:not-in-anchore`, and counted: a running image Anchore never analyzed has no findings, which is not the same as none found. The digest a runtime reports can be a multi-platform index digest where Anchore analyzed one platform's manifest; such a digest is matched through `parent_digest` as described next and is not counted here, unless Anchore holds no image under it either.

**An index digest is matched through `parent_digest`.** A runtime reports the digest a workload was started from. For a multi-platform image that is the index (the manifest list), while Anchore analyzes one platform's image under that image's own `image_digest` and keeps the index digest on it as `parent_digest`. Matched on `image_digest` alone, such a running image would be reported as not in Anchore when Anchore has in fact analyzed it. So a running digest is looked up first as an `image_digest` and, failing that, as a `parent_digest`:

- The findings and documents are read under the analyzed image's own `image_digest`, and that is the digest their host carries.
- The runtime image node keeps the running (index) digest as its identity, and its `analyzed_digests` lists the analyzed images read on its behalf: the digest itself for a direct match, the images under it for a parent match, and an empty list when Anchore holds none in scope.
- `INDEXES_PLATFORM_IMAGE__computing_core` joins the index's host to each analyzed image's host, so a container that runs the index reaches the findings on the image. The edge is computing_core's (req-computing-core-image-index, v0.16.1), so every reader can follow it, the VDR's reach among them; Anchore's `parent_digest` is the evidence it is written from. Until anchore-tap 0.5 the plugin wrote its own `INDEXES_PLATFORM_IMAGE__anchore`, which no other plugin could name; that type is removed (George, D2, 2026-12-13) and a grid that holds it is reloaded.
- Where one index is the parent of several analyzed images (one per platform), all of them are read and all are recorded. None is chosen over the others: the inventory record does not say which platform ran, and a wrong pick would attach another architecture's findings silently. Choosing by the node's platform is possible for Kubernetes (the node's architecture label) and is not built.
- A running digest listed as an image in its own right is read as itself, and the images that name it as parent are not read on its account.
- The repository filter applies to the analyzed image. One that fails it is out of scope, which is not "not in Anchore".

From the vendor's file the image record carries `parent_digest` as a string with no description; that it holds the index digest is from the maintainer's observation of a real instance, not from that file.

**What is written for the running selection.** Always, whatever the `create` settings: one `anchore_runtime_image` per selected inventory item (`req-anchore-inventory`), so what Anchore saw running is on the grid on a node this plugin owns. Then, where `create.kubernetes` is true, the Kubernetes objects behind the selected Kubernetes records; and where `create.ecs` is true, the `aws_core` ECS nodes behind the selected ECS records that the grid does not already hold. With a `create` setting false, nothing of that kind is written and the records are counted.

**Out of scope is not clean.** An image the scope leaves out is not read, and its findings on the grid are left exactly as they were: nothing is withdrawn (`req-anchore-states-3`). The one exception is an image in the configuration's own repositories that the running selection leaves out, in a run with reconcile authority: it stopped running, and its findings are withdrawn as `not_running` (`req-anchore-withdrawal-2`). Out-of-scope images are not listed one by one; the run records how many there were. The scan run also records the settings it ran with, each selector's outcome in `scopes_read` or `scopes_not_read`, and these counts:

| count on the scan run | meaning |
| --- | --- |
| `images_listed` | images in Anchore's list for the account |
| `images_selected` | digests the scope selected |
| `images_out_of_scope` | listed images the scope left out |
| `images_not_in_anchore` | selected digests Anchore does not hold |
| `inventory_stale` | inventory records older than `inventory_max_age_hours`, or with no `last_seen` |

**Build state.** Built, against a canned instance and the vendor's file only: the settings in the run configuration schema (strict; every setting but the selectors required); `tap_plugin/anchore/scope.py`, which decides what counts as running, what is in scope and which images a run reads; the collector's inventory and ECS-container reads and the narrowed image walk; the `anchore_runtime_image` node and `OBSERVES_IMAGE__anchore`; and the settings and counts on the scan run. Also built: the ECS link (`req-anchore-shared-1` to `-4`) and the opt-in ECS creation (`-5` to `-12`), both tested against the real `aws_core` types, which the CI record installs; the test of the race in `-5` shows this plugin's write replacing a provider's container name. Also built: the Kubernetes objects (`req-anchore-inventory-kubernetes`), written into `computing_core` v0.10.4's types when `create.kubernetes` is on. No field here has met a real Anchore.

**A consequence to know.** A finding is withdrawn only when its image is read again and no longer reports it. An image that stops running leaves the scope, is no longer read, and keeps its findings as `current`. The scan run's recorded settings are what tell a reader those findings are no longer being refreshed (open question 1).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-scope-1 | Running Only Must Be Stated | Proposed | Settings without `scope.running_only` fail validation and that configuration is not read; with it `true` and no selector the collector reads the images of every running record; with it `false` it reads every image on the instance that passes the repository filter. | No default, by the maintainer's ruling. |
| req-anchore-scope-2 | Strict Settings | Proposed | The schema refuses an unknown key, an empty list, an account id that is not 12 digits, an empty string, and an `inventory_max_age_hours` below 1 or above 8760 (one year). | |
| req-anchore-scope-3 | The Switch | Proposed | With `running_only` true, only running records select images; with it false, every listed image that passes the repository filter is read, and if an account or context selector is also set the run records that those selectors did not narrow the images read. | |
| req-anchore-scope-4 | Running Means Seen Recently | Proposed | An inventory record selects and creates only when its `last_seen` is within `inventory_max_age_hours` of the run's start; an ECS container takes the `last_seen` of the inventory item with its context and digest; the rest are counted as `inventory_stale`. | Anchore keeps records for up to 120 days. |
| req-anchore-scope-5 | Context Prefixes | Proposed | `context_prefixes` selects inventory items whose context begins with a listed prefix, compared as written. | The Kubernetes context format is read from Anchore's documentation and not yet observed. |
| req-anchore-scope-6 | Accounts From The ARN | Proposed | `aws_account_ids` selects ECS containers whose `arn` names a listed account; no context format is assumed. | |
| req-anchore-scope-7 | Selectors Are A Union | Proposed | A record matched by either running selector is selected; with neither set every running record is. | |
| req-anchore-scope-8 | Prefix On Registry And Repository | Proposed | An image passes the repository filter when the registry, a slash, and the repo of at least one of its tags begin with a listed prefix; with none set every image passes. | |
| req-anchore-scope-9 | A Selector That Cannot Be Read Selects Nothing | Proposed | A selector whose read failed is listed in `scopes_not_read` with the reason and selects no image; the run never falls back to every image. | |
| req-anchore-scope-10 | Out Of Scope Resolves Nothing | Proposed | A finding whose image is out of scope in a run is left unchanged by that run, except an image in the configuration's repositories that stopped running, in a run with reconcile authority (`req-anchore-withdrawal-2`). | `req-anchore-states-3`. |
| req-anchore-scope-11 | Not In Anchore Is Counted | Proposed | A selected digest Anchore does not hold is counted in `images_not_in_anchore` and recorded as not read; no finding or verdict is written for it. | |
| req-anchore-scope-12 | The Observation Is Always Written | Proposed | Every selected inventory item yields an `anchore_runtime_image`, whatever the `create` settings. | |
| req-anchore-scope-13 | Creation Follows Its Setting | Proposed | Kubernetes objects are written only when `create.kubernetes` is true and `aws_core` ECS nodes only when `create.ecs` is true; otherwise the records are counted and nothing of that kind is written. | |
| req-anchore-scope-14 | The Run Records Its Settings | Proposed | The scan run holds the scope and create settings as configured and the five counts above. | |
| req-anchore-scope-15 | Workarounds Are Marked | Retired | The envelope read carried a `WORKAROUND` comment naming `unified-systems-com/tap#907`. | Retired with tap 0.6.0: the settings moved to the run configuration and the workaround is gone. |
| req-anchore-scope-16 | A Running Index Digest Matches By Parent | Implemented | An inventory record whose digest equals a listed image's `parent_digest` is selected and read under that image's `image_digest`, and is not reported as not in Anchore. The runtime image keeps the running digest and records the analyzed digests in `analyzed_digests`; several images under one index are all read and all recorded; a direct `image_digest` match takes precedence. | `test_collector_parent_digest.py` |

#### Open questions

1. Should findings of an image that has left the scope be marked in some way, so "current" does not also mean "no longer being read"?
2. Is 24 hours the right default for `inventory_max_age_hours`? It depends on how often Anchore's agents report, which is unobserved.
3. Does every ECS container in `/ecs-containers` have a matching `/inventories` item to take `last_seen` from? If not, those containers can never count as running. And does `/ecs-containers` keep records of containers that have stopped? If it does, a stopped container shares its freshness with any running container of the same image in its context, and a container-specific signal is needed before `create.ecs` can be trusted there.

### Findings And Vulnerabilities
----
RID: `req-anchore-findings`

Status: `In Development`

How Anchore's vulnerability results become Anchore-owned nodes. Each holds what Anchore returned, in the form it returned it. This plugin writes no `compliance_core` node and changes no shared record; how a finding is read beside another scanner's is a later layer.

#### Implementation

- `anchore_scanner` (`anchore.area: run`): one per Anchore instance and account, with `scanner_key` the envelope's `instance_name` and the configuration's account together, so two accounts on one instance are two scanners and one instance reached at another address is one (anchore-tap#106). `api_root` records where it was last reached: the lower-cased host, the port unless the default, and the path of `base_url` as configured. The API root and the reported version are facts on the scanner, not part of its key.
- `anchore_scan_run` (`anchore.area: run`): one per collection, carrying the probe results, the self-test verdict and the lists of scopes not read, with `RUN_OF_SCANNER__anchore` to its scanner. It is a run-minted type (`req-tap-cares-run-id`): its key is `(scanner_key, tap_run_id)`, where `tap_run_id` is core's field, the id of the collection job that wrote it, stamped by core when the run submits. The collector sends no run id of its own. `last_seen_run_id` on a finding, a malware finding, a policy evaluation and a VEX annotation holds the same id as text, taken from the run's configuration (`collection_job_entity_id`) because the collector needs it before the run record is written. The run record is the run's last write, after the image writes and any withdrawals: core stamps every write of a job with the same id whichever write carries the run record, so a withdrawal written before it names the run that the record, once written, is.
- `anchore_finding` (`anchore.area: finding`): one per assertion. Its key is `(scanner_key, vulnerability_id, target_kind, target_key, package_key)` and never the run. The `vulnerability_id` is the identifier Anchore reports, stored as returned, with no choice between CVE and other identifiers and no alias resolution. For an image the target key is the image host's key; for a repository source it is the source's Anchore id within the scanner, and v0 has no source node, so a source finding attaches to the package it concerns and to the source's `sbom_document`, not to a source node. Whether a source finding can name an image is unobserved. The scanner is in the key so that two Anchore instances or accounts reporting the same assertion are two findings, and one instance's successful read can never resolve a finding another still reports.
- The finding's fields are those Anchore's vulnerability record carries, documented in the vendor file and unobserved: `severity` as the string Anchore returns, with no enum, no case change and no mapping; `fix` and `suggested_fix_version` as returned; `fix_observed_at`; `will_not_fix`; `is_kev` and `epss`, each from the entry's top level where it carries one and otherwise from its `nvd_data` entries (an instance may fill only those: `is_kev` is then true if any entry says true, false if one says false and none true, and null if none says; `epss` is then every entry's `epss` object, in order, none chosen; anchore-tap#136); `epss`, `nvd_data` and `vendor_data` as the lists Anchore returns, each entry kept with its source, its Primary or Secondary marker and its scores, none chosen over another; and `annotation_status`. Whether a list is stored as a JSON column or as child nodes is decided from recorded responses, and until then it is a JSON column. A response field the contract extract does not name is not stored in v0; whether to keep unnamed fields is decided from recorded responses. An absent field is `null`, an observed-empty list is `[]`.
- `state` is `current` or `withdrawn` (`req-anchore-states-6`; `resolved` only on rows earlier versions wrote), with the run that last saw the finding, and `withdrawal_reason` and `withdrawn_at` while withdrawn.
- **Build state.** The three node types and `RUN_OF_SCANNER__anchore`, `FOUND_ON_IMAGE__anchore`, `FOUND_IN_PACKAGE__anchore`, `ABOUT_VULNERABILITY__anchore` and `FOUND_IN_SBOM__anchore` are defined, with fields taken from the vendor file and not observed. `ABOUT_VULNERABILITY__anchore` needs no change in `compliance_core`: the grid allows an edge when either endpoint's declaration or the edge definition permits it and refuses only an endpoint that declares an empty list, so `compliance_core`'s list of what may point at a vulnerability does not block it, and `compliance_core` is a vocabulary dependency in `depends_on`. `FOUND_IN_SBOM__anchore` is defined: `computing_core` v0.10.3 removed the empty `INBOUND_EDGES` declaration that blocked every edge into a document, so the edge needs no change there and the plugin's CI record pins that release. The finding's `package_key` is the sha256 of the compact JSON array of Anchore's `package` and `package_path` as returned (a null part stays null), validated against those two columns and a fixed 64 characters so no package value can make a finding unrepresentable or an index row oversized; which fields identify a package is provisional until recorded responses show it. The collector (`collectors/anchore_collector/collector.py`, `decompose.py`, `store.py`; registered as `anchore:anchore`) reads every credential in scope `anchore`, and per scanner probes, self-tests, lists the images and reads the vulnerabilities of each analyzed image, then submits one GRIFT batch of scanner, scan run and finding nodes addressed by batch-local refs (identity is the declared natural key; no id is derived). A finding a successful read of its image no longer reports is rewritten with `state` withdrawn, reason `not_returned`, and every other field as it was (`req-anchore-states-6`); an image that was not analyzed, was not read, or left the list leaves its findings untouched and is listed in `scopes_not_read`; a response value the model cannot hold (a wrong form, or over a column's length) is stored as null and listed on the run, except a package or path, which is part of the finding's identity: that entry is not stored. An entry with no usable identifier is counted, and a read in which any entry was not stored withdraws nothing for that image (listed as `resolution:<digest>` in `scopes_not_read`); image-list entries without a usable digest are listed as `source:images:entries`. Every read runs under a wall-clock ceiling. Each analyzed image's findings are linked by `FOUND_ON_IMAGE__anchore` to the image host (computing_core host, host type `oci-digest`, the digest as `stable_id`), which is written with only its digest and kind when the grid has none and is never rewritten when it has one; a digest that is not a plain `sha256:` plus 64 lower-case hex characters names no host, so its findings are left unlinked and counted. `ABOUT_VULNERABILITY__anchore` is written only for a finding whose `vulnerability_id` equals, exactly and case-sensitively, the `vuln_id` of a vulnerability already on the grid; none is created or changed. Not yet built: `FOUND_IN_PACKAGE__anchore` (a computing_core package is keyed by ecosystem, name and version, and mapping Anchore's package fields onto those would be interpretation, so it waits for the SBOM parse) and `FOUND_IN_SBOM__anchore` (defined for source findings, and no source is read yet); VEX, application and inventory reads.
- Edges: `ABOUT_VULNERABILITY__anchore` to the shared `compliance_core__compliance_vulnerability`, to the record with exactly the finding's `vulnerability_id`. Until 2026-11-17 this plugin linked only to a record that already existed and never wrote one. By the maintainer's ruling of that date it creates the record when the grid holds none and gives it Anchore's CVSS score where it has none (`req-anchore-neutral`); it changes nothing else on a record it finds. `FOUND_ON_IMAGE__anchore` to the image host, `FOUND_IN_PACKAGE__anchore` to the package, and `FOUND_IN_SBOM__anchore` to the `sbom_document` for a source finding. A finding attaches to the image, SBOM or package it concerns; the application graph reaches it by traversal and the finding is never copied under an application.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-findings-1 | Nothing Written To compliance_core | Proposed | The plugin declares the scanner, scan-run and finding types itself and writes no `compliance_core` node; the only `compliance_core` node it touches is the vulnerability, by edge. | Anchore's data is not mixed into a shared substrate. |
| req-anchore-findings-2 | Keyed By Assertion | Proposed | A finding's key names the vulnerability and its target, never the run; two runs reporting the same assertion are one finding. | |
| req-anchore-findings-3 | Fields As Returned | Proposed | Severity, fix, fix version, KEV flag, EPSS, NVD and vendor score lists are stored as Anchore returns them, with no enum, mapping, selection or consolidation. | Reading Anchore beside other scanners is a later layer. |
| req-anchore-findings-4 | Not Copied Under Applications | Proposed | The same finding is never stored under an application, version or asset; the application graph reaches it by traversal. | Findings stay on the image or SBOM. |
| req-anchore-findings-5 | Shared Vulnerability Is Linked By Exact Identifier | Implemented | `ABOUT_VULNERABILITY__anchore` joins a finding to the shared vulnerability record whose identifier is exactly the finding's, compared case-sensitively with no alias resolved. A record under another spelling is a different record. | Until 2026-11-17 the plugin never created that record; it now creates one that is absent (`req-anchore-neutral-3`). `tests/test_collector_links.py::TestSharedVulnerability`. |
| req-anchore-findings-6 | Instance In The Key | Proposed | A finding's key includes the scanner key (instance and account); the same assertion from two instances or accounts is two findings, and resolution is scoped to one scanner. | Two instances or accounts can report the same assertion. |
| req-anchore-findings-7 | Source Findings Have A Key | Proposed | A finding read at source scope has a key built from target kind `source` and the source's Anchore id; it is never given an invented image identity and is never skipped. | A finding at source scope has no image digest to borrow a key from. |
| req-anchore-findings-8 | Fix Fields Keep Three States | Proposed | `fix`, `suggested_fix_version` and `fix_observed_at` are `null` when Anchore did not return them and are never filled from another field; `will_not_fix` is `null` when absent, not `false`. | A missing fix field is unobserved, not "no fix". |

### SBOMs
----
RID: `req-anchore-sbom`

Status: `In Development`

Anchore offers each image's and source's SBOM in three formats. All three are stored as documents; the CycloneDX one is parsed into packages.

#### Implementation

Reads `/sboms/native-json`, `/sboms/spdx-json` and `/sboms/cyclonedx-json` per image (and the source equivalents). Each is recorded as a `computing_core__sbom_document` (content digest over the exact bytes, never the body). The CycloneDX document, and only that one, is parsed with `computing_core`'s CycloneDX parser into `package`, `library` and edges, for CycloneDX 1.4 to 1.7. Anchore's documents are unsigned, so they are parsed under `computing_core`'s `source-authenticated` outcome (`req-computing-core-sbom-source-auth`, computing_core v0.10.5): this client fetched the bytes itself, with the operator's credential, over verified TLS. The document row keeps `verified` null, names the scanner key in `authenticated_source`, and is never marked verified.

**What is parsed, and what is only recorded.**

- Over plain `http` the third condition (verified TLS) does not hold. Since computing_core v0.16.0 the caller states its transport and the installation decides (req-computing-core-sbom-source-auth-8, -9; George Q97, 2026-12-13). The CycloneDX document is parsed only where the run configuration asks (`sbom.plaintext_sources` true) and the installation allows it (`TAP_COMPUTING_CORE_SBOM_PLAINTEXT_SOURCES=allow`); it is then stated to computing_core as `plaintext`, its row records that transport, and the run warns. Otherwise it is recorded as before, with the unsigned note, and not parsed, and the reason under `sbom-inventory:<digest>` names which of the two refused (req-anchore-sbom-10).
- A document the parser refuses (over its 32 MiB cap, which was 8 MiB before computing_core 0.16.2, not CycloneDX 1.4 to 1.7, no usable component) is recorded the same way, with the parser's reason. That row is this scanner's own unparsed record, not a refusal: a later run that can parse the document (a larger cap) parses it and updates the row (the bullet below on a document this scanner recorded earlier).
- A document the grid already holds as refused by a verifier (a signature check that failed) is not read at all. A document recorded without parsing is not refused in this sense.
- A document another collector wrote, verified by a signer or recorded as not observable, is never rewritten and nothing is staged from it. It is parsed only to learn which packages it lists, so findings can be joined to the packages that collector put on the grid.
- A document this scanner recorded under an earlier release, with the unsigned note naming its own instance and account, is parsed now and its row is updated. A row whose note or source names any other instance, account or collector is another collector's.
- The same bytes recorded earlier in the same run by a scanner that could not parse them (it reads over plain `http`) are not staged over by a later scanner: the batch holds that one document row, and findings are joined only to packages the grid already holds.
- A document this plugin has already staged for this image is not staged again. Its inventory is on the grid.

**What is written.** The parser's rows as it returns them: package, library, source-package and operating-system nodes, `INSTALLS_PACKAGE` from the image's host, and its own document row and `DESCRIBES_HOST` edge, which stand in for this plugin's. The parser names the host by entity id, which a host staged in the same batch does not have yet; a placeholder id derived from the digest is passed in and each edge end that carries it is rewritten to the host's natural key. A node shared by several images is staged once per batch. Signed and unsigned inventory share nodes and the last writer wins, as ruled in computing_core.

**Findings are joined to packages by the full key (George, Q92, 2026-12-13).** The finding's purl gives computing_core's package key `(ecosystem, distro, name, version)` by computing_core's own rule (`package_identity`, Q98): the distribution is the purl namespace, else the one distribution the image's parsed document states (its operating system); the name and version are the purl's own. The package is the one in the image's parsed document; else the one the grid holds under that key from any writer (D1b), so the edge reaches packages others wrote and never duplicates them; else, where `create.packages_from_findings` is on, one created from the finding with its key fields only (D1c, req-anchore-sbom-9). The neutral finding's carrier is the package only where the image's parsed document holds it, as before; otherwise the image. The run reports how each finding met its package (`PACKAGE_JOINS`). The earlier rule, a join only where the finding's purl equalled a document purl character for character, missed every finding whose purl spelled its qualifiers differently (ANCHORE-1, 2026-12-13). A finding with no purl, or one the document does not list, gets no edge. Whether Anchore spells a purl the same way in a finding and in its SBOM is unobserved.

**Size.** Every row of every parsed image goes into the run's one batch. A large instance makes a large batch; splitting it is not built, and the run's log gives the row count.

The SPDX and native JSON documents are stored but not parsed in v0.

**Build state.** The collector records, per analyzed image and per format Anchore serves (`sboms/native-json`, `sboms/spdx-json`, `sboms/cyclonedx-json`), one `computing_core__sbom_document` whose key is the SHA-256 of the response body exactly as received, with `verified` null, no signer, and a note that it is unsigned and from which instance and account; the body is never stored. The formats are recorded as `anchore-native`, `spdx` and `cyclonedx`. For CycloneDX only, the document's own header (`specVersion`, `serialNumber`, `version`, `metadata.timestamp`, the number of components) fills the record where the record can hold it, for a document that is recorded and not parsed. A document describes its image host (`DESCRIBES_HOST__computing_core`); bytes shared by two images, two formats or two scanners are one document, and a document the grid already holds (possibly written by another collector, verified and signed) is linked to and never rewritten. The documents are separate reads from the vulnerabilities, so a failed vulnerability read does not stop them. A body is read within the client's response cap (`limits.max_response_mib`, 64 MiB unless the operator sets it; `req-anchore-limits`), which is an accepted resource budget and not a tighter limit; it is parsed as JSON as the standard defines it (NaN and Infinity are refused), and one nested too deeply to read is listed as not read. An image host written for a digest is a stub (host type, digest and kind only) that any later collector's fuller record replaces. The vendor file describes these bodies as a string, which is not what an instance returns, so they are checked only for being JSON, not against that schema. A format the instance does not serve, or a body that is not JSON, is listed in the scan run's `scopes_not_read`. Not yet built: the source equivalents, the source-authenticated outcome and the CycloneDX parse. One known gap in the record: computing_core's `component_count` has no null, so a document whose count is not read (SPDX, native) holds 0, which means unobserved, not empty.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-sbom-1 | Three Formats Recorded | Proposed | For each image and each repository source, the native, SPDX and CycloneDX documents are each recorded as an `sbom_document`. | Store all three formats. |
| req-anchore-sbom-2 | Only CycloneDX Parsed | Implemented | Only the CycloneDX document is parsed into packages, as source-authenticated; the other two are recorded unread. | `test_collector_sbom_inventory.py::TestParsed` |
| req-anchore-sbom-3 | Never Marked Verified | Implemented | No Anchore document has `verified` true or a signer; the trust level names the source. | |
| req-anchore-sbom-4 | Recorded Where It Does Not Qualify | Implemented | Over plain `http` unless the run and the installation both allow it (-10), or where the parser refuses the document, it is recorded with the unsigned note and not parsed, and the run names the reason under `sbom-inventory:<digest>`. A document the grid holds as refused is not parsed. | `::TestNotParsed`, `::TestAnotherCollectorsDocument`. Replaces "Safe Until The Outcome Exists", which computing_core v0.10.5 retired. |
| req-anchore-sbom-5 | Subject Is The Image Host | Proposed | Each document describes the image host (`DESCRIBES_HOST`) of the digest it is for. | |
| req-anchore-sbom-6 | Findings Joined To Packages | Implemented | A finding has `FOUND_IN_PACKAGE__anchore` to the package of its purl's full key `(ecosystem, distro, name, version)`: the one in its image's parsed document, else the one the grid holds under that key, else one created from it (-9). Another distribution's package of one name and version is never joined. | `::TestParsed`, `tests/test_collector_package_joins.py::TestTheFullKeyJoin`. George Q92 D1a, D1b, 2026-12-13. |
| req-anchore-sbom-9 | A Package Created From A Finding | Implemented | Where no package exists under a finding's key and `create.packages_from_findings` is on (the default), one is created with its key fields only and joined; a later run joins the same one. Off, none is created and the run counts the finding as not created. `create.packages_from_findings` is the one setting with a default, by the owner's explicit ruling, the stated exception to explicit over silent. | `test_collector_package_joins.py::TestCreatedFromAFinding`. George Q92 D1c, 2026-12-13. |
| req-anchore-sbom-10 | Plain Http Is The Run's And The Installation's Call | Implemented | `sbom.plaintext_sources` is required, with no default (run configuration v4; a v3 configuration is refused until it states it). Over plain `http`, the CycloneDX document is parsed only where it is true and the installation allows plaintext sources; the document records `authenticated_transport` `plaintext` and the run warns `SBOMS_PARSED_OVER_PLAINTEXT`. Asked but refused by the installation, it is recorded and not parsed and the run warns `SBOMS_PLAINTEXT_REFUSED`. Over TLS the setting changes nothing. | `test_collector_package_joins.py::TestPlaintextSources`, `test_collector_limits.py::TestConfigurationMigrations`. George Q97d, 2026-12-13. |
| req-anchore-sbom-11 | An Image Finding Is Found In Its SBOM | Implemented | Each finding of an image whose CycloneDX document this run parsed has `FOUND_IN_SBOM__anchore` to that document; a finding whose image's document was recorded without parsing has none. | `test_collector_package_joins.py::TestFoundInSbom`. George Q93 D4, 2026-12-13 (ANCHORE-4: the edge was declared and never written). |
| req-anchore-sbom-12 | Every SBOM Not Parsed Is Warned | Implemented | Every SBOM document the run records and does not parse into an inventory is counted under a fixed reason: SPDX and Anchore-native documents (this plugin parses only CycloneDX), plain http not asked for or refused by the installation, a CycloneDX document over one of the parser's caps (size, depth, components) or otherwise refused by it, a document a verifier refused or another collector holds unverified, a digest that names no host, or a scanner key too long to name as the source. The run warns `SBOMS_NOT_PARSED` with the total and the count per reason; a CycloneDX one is also on the scan run's not-read list. None is only in that list. | `test_collector_package_joins.py::TestEverySbomNotParsedIsWarned`. George's field log, ANCHORE-4 (2026-12-14). |
| req-anchore-sbom-13 | An Ineffective Plain-Http Setting Is Said First | Implemented | Where an instance is read over plain http, `sbom.plaintext_sources` is true and the installation refuses plaintext SBOM sources, the run warns `SBOM_PLAINTEXT_SETTING_INEFFECTIVE` before it reads anything, naming both settings and what to change. It is a warning, not a refusal, since the installation's setting can change between save and run. A warning when the configuration is saved needs a core hook TAP does not have. | `test_collector_package_joins.py::TestTheSettingIsCheckedBeforeTheRunReads`. George's field log, ANCHORE-4 (2026-12-14). |
| req-anchore-sbom-7 | Another Collector's Document Is Not Rewritten | Implemented | A document the grid holds from another collector keeps every field it had, and no inventory is staged from it; findings are joined only to packages the grid holds. | `::TestAnotherCollectorsDocument` |
| req-anchore-sbom-8 | Staged Once | Implemented | A second run over the same document for the same image stages no inventory row again and still joins a new finding to its package. A document recorded under an earlier release is parsed and its row updated. | `::TestParsed`, `::TestAnotherCollectorsDocument` |

### The Application Graph
----
RID: `req-anchore-application`

Status: `Proposed`

Anchore's application is a small graph of four levels: an application, its versions, each version's assets, and the image or SBOM behind each asset. It is mapped as nodes and edges, not as one node holding links as values.

#### Implementation

Three Anchore-specific types, each with `anchore.area: inventory`:

- `anchore_application`: key `(scanner_key, application_id)`. Name, description, the organization name Anchore shows for it, the owning policy id, and the version count as Anchore reports it. The contact's name, email and phone are personal data and are not stored: the VDR use does not need them, and the plugin asks for no more than it uses.
- `anchore_app_version`: key `(scanner_key, application_id, version_id)`. Name, description, status (`in_progress`, `released`, `eol`), release date. Policy results are `req-anchore-policy-result`.
- `anchore_asset`: key `(scanner_key, application_id, version_id, asset_id)`. Name, type (one of application, container, device, file, firmware, library, module, filesystem, virtual_machine_disk, unknown), reference, and the annotations Anchore holds on it (at most ten, with keys up to 150 and values up to 1000 characters, set by Anchore's users; stored as reported, less the operator's `annotation_excluded_keys`, the same setting as for Kubernetes annotations).

Edges: `HAS_VERSION__anchore` (application to version), `PRECEDES_VERSION__anchore` (a version to the one after it, from Anchore's previous-version pointer), `CONTAINS_ASSET__anchore` (version to asset), `REFERENCES_IMAGE__anchore` (asset to the image host) and `REFERENCES_SBOM__anchore` (asset to `sbom_document`). The image host is a `computing_core__host` with host type `oci-digest` and the manifest digest as `stable_id` (`computing-core-tap` pull request 60). An asset whose artifact carries a tag but no digest gets no image edge; the digest is unobserved and none is invented. 

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-application-1 | Graph, Not Links In A Value | Proposed | The application, version and asset are three node types joined by the edges above; no node stores another node's id as a value to be followed. | Map the application as a subgraph. |
| req-anchore-application-2 | Version Chain | Proposed | `PRECEDES_VERSION__anchore` follows Anchore's previous-version pointer, and a missing pointer draws no edge. | |
| req-anchore-application-3 | Edges To Existing Nodes | Proposed | An asset's image edge targets the `computing_core` image host and its SBOM edge targets the `sbom_document`; neither is a new Anchore type. | |
| req-anchore-application-4 | No Invented Digest | Proposed | An asset with no digest draws no image edge and is recorded with the digest unobserved. | |
| req-anchore-application-5 | Dimensions | Proposed | The three types declare `anchore.area: inventory`. | |
| req-anchore-application-6 | Annotations Less Excluded Keys | Proposed | An asset's annotations are stored as reported, less the operator's `annotation_excluded_keys`. | The same setting governs Kubernetes annotations. |
| req-anchore-application-7 | No Contact Personal Data | Proposed | An application's contact name, email and phone are not stored; only the organization name is. | Contact details are personal data the evidence does not need. |

### VEX Annotations
----
RID: `req-anchore-vex`

Status: `Partial`

A VEX annotation is a statement that says whether a vulnerability matters for a package ("CVE-X in package Y is `not_affected`, because `vulnerable_code_not_present`"). Anchore stores them at two scopes, an image and an application version, with the same fields. They live in Anchore-specific nodes linked to the neutral vulnerability and package nodes, and are never turned into a VDR factor automatically.

#### Implementation

One type, `anchore_vex_annotation` (`anchore.area: annotation`), key `(scanner_key, scope_kind, scope_id, annotation_id)` where `scope_kind` is `image` or `app_version` and `annotation_id` is Anchore's uuid. Fields: the vulnerability id; package name, version and type (the package scope is null when the annotation is about a whole image; what that means in practice is unobserved); `status` (`not_affected`, `affected`, `fixed`, `under_investigation`); `justification` (the six values Anchore defines); status notes; impact statement; action statement; additional details; source (type `external` or `user`, and a name); Anchore's version number and its created and updated times; `state` (`current` or `withdrawn`); and the entry as returned, in `record`.

**Built: the image scope.** One read per image read, `GET /images/{image_digest}/vuln-annotations`. The application-version scope waits for the application graph (`req-anchore-application`); the type and its key already carry it.

Edges, each from the annotation:

- `ANNOTATES_IMAGE__anchore` to the image host.
- `ANNOTATES_FINDING__anchore` to each finding of the same read whose `annotation_uuid` is this annotation's uuid. That uuid is Anchore's own statement of which annotation it applied to the finding, so the join is exact. Nothing is joined by vulnerability id or package name: that would be this plugin deciding which statement applies.
- `ABOUT_VULNERABILITY__anchore` to the `compliance_vulnerability`, where one exists with exactly the annotation's identifier.
- `ABOUT_PACKAGE__anchore` to a `package`, only when exactly one package in the image's parsed inventory has the annotation's package name and version. Anchore's package type (`rpm`, `python`) is not a purl ecosystem and is not translated into one, so two packages sharing a name and version get no edge. `ANNOTATES_VERSION__anchore` comes with the application-version scope.

The free-text fields (status notes, impact and action statements, additional details) are operator-authored evidence and are the point of the type; they are stored as Anchore returns them, in unbounded text columns, and are not redacted by this plugin, so the grid's own access control is what protects them and an operator should treat them as sensitive. Whether an application version inherits its images' annotations is unobserved; both scopes are stored as Anchore reports them and nothing is merged.

An annotation the grid holds as current that a whole read of its image no longer returns is re-sent with `state: withdrawn` and kept. A read that failed withdraws nothing, and neither does a read in which some entry could not be stored (it had no usable uuid or vulnerability id), because that entry may be the one held; the run records why. An annotation returned again is current again.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-vex-1 | One Type, Scope In The Key | Implemented | A single `anchore_vex_annotation` type serves both scopes, with `scope_kind` and `scope_id` in its natural key. Image scope is written; an entry is stored as returned, the keys the model has no field for included. | One type; a later split is an accepted risk. `tests/test_collector_vex.py::TestAnnotations`. |
| req-anchore-vex-2 | Scope Edge Matches Scope | Partial | An image-scope annotation has `ANNOTATES_IMAGE__anchore` and no version edge, and the reverse for an application-version scope. | The image half is implemented; the version half waits for the application graph. |
| req-anchore-vex-3 | Linked To Existing Nodes | Implemented | Each annotation has `ABOUT_VULNERABILITY__anchore` when the shared vulnerability node exists with exactly the annotation's identifier, on the grid or created by a finding of the same run; an annotation creates no record itself, and `ABOUT_PACKAGE__anchore` when exactly one package of the image's parsed inventory has its package name and version. | The plugin never creates or patches the shared vulnerability, and never translates Anchore's package type. `::TestPackageScope`. |
| req-anchore-vex-4 | No Automatic VDR Mapping | Implemented | No VEX status is written into any VDR factor by this plugin, and no finding's state is changed by an annotation. | VEX nodes link to the VDR nodes without automatic mapping; mapping belongs to the VDR plugins. |
| req-anchore-vex-5 | Null Package Scope Kept | Implemented | A null package scope is stored as null and is not widened to every package of the image. | Meaning to be observed on the trial. |
| req-anchore-vex-6 | Free Text Is Evidence, Not Redacted | Implemented | The free-text fields are stored as returned; no redaction or scanning is attempted, and the fields are described as operator-authored free text. | The free-text fields are operator-authored and can hold anything an operator typed. This plugin stores them as Anchore returns them and neither scans nor redacts them: the operator who writes a VEX statement is responsible for what it contains. The grid has no per-field classification that this plugin could set, so the fields are described as operator-authored in their `help_text`, and who can read them is the grid's read authorization, not this plugin's. |
| req-anchore-vex-7 | Withdrawn Annotations Stop Asserting | Implemented | An annotation Anchore no longer reports on a whole read of its image is marked `withdrawn` and kept; a failed read, or one with an entry that could not be stored, withdraws nothing. A `not_affected` or `fixed` statement that has been withdrawn is not an assertion any consumer may rely on. | An annotation Anchore stops reporting must stop asserting. `::TestWithdrawal`. |
| req-anchore-vex-8 | Joined To A Finding By Anchore's Own Uuid | Implemented | `ANNOTATES_FINDING__anchore` is written from an annotation to each finding of the same read that carries its uuid in `annotation_uuid`, and to no other finding. | `::TestAnnotations::test_a_finding_is_never_joined_by_vulnerability_alone`. |

### Policy Results
----
RID: `req-anchore-policy-result`

Status: `Proposed`

Anchore evaluates policy per application version. The result is stored on the version, because it is scoped to the version and cannot be derived from images alone.

#### Implementation

From `GET /apps/{app_id}/versions/{version_id}/policy/status` and the policy-findings reads: on `anchore_app_version`, `policy_status`, `policy_id`, `policy_evaluated_at` and counts of findings by action, each `null` when not read. The individual policy findings are not stored as nodes in v0: Anchore's policy findings are already reachable through the vulnerability findings they reference, and a per-finding policy node would copy facts the finding already carries. They are listed as Backlog in the non-goals.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-policy-result-1 | Status On The Version | Proposed | `policy_status`, `policy_id`, `policy_evaluated_at` and finding counts are properties of `anchore_app_version`. | |
| req-anchore-policy-result-2 | Unevaluated Is Null | Proposed | A version Anchore has not evaluated has `null` policy fields, not a passing status. | |

### Anchore's Record Of An Image
----
RID: `req-anchore-image`

Status: `In Development`

An image on the grid is `computing_core`'s host keyed by its digest. Facts true of the image whoever looks belong there. What Anchore alone knows, the state of its own analysis, belongs on a node this plugin owns. Ruled by the maintainer 2026-11-11: a generic fact goes in the generic type, and an Anchore node is warranted only for what the generic node cannot hold.

#### Implementation

**The node.** `anchore_image` (`anchore.area: image`), key `(scanner_key, image_digest)`. From each entry of the image list (`GET /images`) the run selects: `analysis_status`, `image_status`, `parent_digest`, `created_at` and `last_updated` as returned, a display `reference`, and `record`, the entry exactly as returned (`req-anchore-record`). `RECORDS_IMAGE__anchore` joins it to the image's host. It is written from the list the run has already read, so an image whose findings could not be read this run, or that Anchore has not finished analyzing, still has its record.

**The host's name and operating system.** `computing_core`'s host has a `name` and an `os`, and its spec says an image's name is its reference. So:

- `name` is the first of the record's `image_detail[].full_tag` values in sorted order, so the choice does not move with the order Anchore lists them. An image has as many names as it has tags; the rest are in `record` until `computing_core` has a type for an image tag.
- `os` is `image_content.metadata.distro` and `distro_version`, joined by a space.
- A host this run creates carries both. A host the grid already holds gets only the ones it lacks: a name or operating system another collector wrote is not replaced.

tap has no write that yields to a value already held (`unified-systems-com/tap#1172`), so the fill is a read and then a write of only the lacking fields. A collector that fills the same field between the two is overwritten. The code carries a `WORKAROUND` comment naming that issue.

**The image's other generic facts.** `computing_core` v0.10.6 gives the host `architecture`, `image_size_bytes` and `image_layer_count`, and they are filled the same way as the name: from `image_content.metadata.arch`, `image_size` and `layer_count`, in full on a host this run creates and only where lacking on a host the grid holds. A value the field cannot hold (an architecture over 32 characters, a negative or non-integer size) is left out and stays in `record`. `image_built_at` is never written: Anchore's record carries when Anchore created its own record, not when the image was built. On a `computing_core` without these fields none is sent.

**Tags.** Each `image_detail` entry that carries a registry, a repository and a tag is `computing_core`'s `image_tag`, keyed by those three, with `TAGS_IMAGE__computing_core` to the image's host. The edge's `detected_at` is Anchore's `tag_detected_at` where it reads as a time. It says Anchore saw the tag on this image; it does not say the tag points there now. A tag two images carry is one node with an edge to each. A tag whose reference is outside `repository_prefixes` is outside the scope and is not written. An entry missing a part, or with a part longer than the type holds, names no tag. On a `computing_core` without the type no tag is written.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-image-1 | One Record Per Image | Implemented | Each image the run selects has one `anchore_image` holding its analysis state and `record`, joined to its host by `RECORDS_IMAGE__anchore`; a second run writes no second node or edge. | `tests/test_collector_image_record.py::TestTheRecord` |
| req-anchore-image-2 | Written Whatever Else Is Read | Implemented | An image Anchore has not finished analyzing, or whose findings were not read, still has its record. | |
| req-anchore-image-3 | A New Host Is Named | Implemented | A host this run creates for an image carries the reference as `name` and the distribution and version as `os`, each only where Anchore's record gives it. | `::TestTheHostsName`, `::TestNaming` |
| req-anchore-image-4 | An Existing Host Is Filled, Not Replaced | Implemented | A host the grid holds gets only the `name` or `os` it lacks; one it holds is left as it is. | The read-then-write race is stated above. |
| req-anchore-image-5 | Tags Are Generic Nodes | Implemented | Each whole tag Anchore lists for an image is one `computing_core__image_tag` with `TAGS_IMAGE__computing_core` to the image's host, carrying `detected_at` where Anchore gives a time; a second run writes no second node or edge; a tag outside `repository_prefixes` is not written. | `tests/test_collector_image_facts.py::TestTags` |
| req-anchore-image-6 | The Image's Facts Go On The Host | Implemented | `architecture`, `image_size_bytes` and `image_layer_count` are written to the host from Anchore's record, in full on a host this run creates and only where lacking on one the grid holds, a held zero included; `image_built_at` is never written. | `::TestFacts` |

### Records Kept As Returned
----
RID: `req-anchore-record`

Status: `In Development`

Ruled by the maintainer 2026-11-11: what comes from upstream is kept. A node made from an Anchore record keeps that record whole, in a `record` field, beside the fields taken from it. A key the model has no field for is then not lost: it is in `record`.

#### Implementation

`record` is a JSON object, null on a row written before it was recorded. It holds the upstream entry exactly as returned: on `anchore_finding` the vulnerability entry, on `anchore_runtime_image` the inventory item, on `anchore_image` the image list entry. The typed fields stay what queries and keys use; `record` is what is read when a field is missing. A finding that a later run resolves keeps the record it had.

The scan run still counts the response keys no field holds; with `record` they are a note about the model, no longer a loss.

Nothing under the ruled exclusions reaches a `record`: no secret-search or retrieved-file result is read at all. A `record` can hold whatever an operator typed into Anchore, such as an annotation on an image. Who can read it is the grid's read authorization.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-record-1 | The Entry Is Kept Whole | Implemented | `record` on a finding, a runtime image and an image equals the upstream entry it was made from, including keys the model has no field for. | `tests/test_collector_image_record.py::TestRecordsAsReturned`, `::TestTheRecord` |
| req-anchore-record-2 | Kept Through Resolution | Implemented | A finding marked withdrawn keeps the `record` it last had. | |

### Policy Evaluation Per Image
----
RID: `req-anchore-image-policy`

Status: `In Development`

Anchore evaluates each image against a policy and returns pass or fail, the final action, and the rules that fired. That verdict is the compliance gate, a different fact from the findings behind it, and it is landed as Anchore returned it. This is the per-image evaluation; the per-application-version one is `req-anchore-policy-result`.

#### Implementation

Everything Anchore-shaped below is from the vendor's OpenAPI file (2.20.0) and not from a recorded response.

- **The read.** `GET /images/{image_digest}/check`, which requires a `tag`. Anchore evaluates under a tag because a policy's mapping rules select by registry, repository and tag. So there is one read for each full tag the image record lists, sent with `base_digest=auto` as the vulnerabilities read is; an instance that answers that with HTTP 400 or 422 is asked again without it.
- **The node.** `anchore_policy_evaluation` (`anchore.area: policy`), key `(scanner_key, image_digest, evaluated_tag, policy_id)`. From the response's first evaluation, which without `history` is the latest: `status`, `final_action`, `final_action_reason`, `number_of_findings`, `evaluation_time`, `comparison_image_digest`, `image_allowlisted`, `image_denylisted`. `record` is the whole response (`req-anchore-record`), so the evaluation's own findings, the matched mapping rule and any allowlist match are kept though no field holds them. `EVALUATES_IMAGE__anchore` joins it to the image's host.
- **Not read is said.** A tag whose read fails, or whose response names no policy, holds no evaluation, or says it evaluated some other tag or some other image, is recorded as not read under `policy:<digest>:<tag>` and never fails the image. So is a tag longer than 512 characters, which cannot key an evaluation, and a tag the run's time limit was reached before: the limit is checked between the tags of one image as it is between images.
- **An image with no tag** has no evaluation in Anchore to read. That is nothing there, not something unread, so it is counted in the run's log and not listed as not read.
- **A replaced verdict is marked.** Each evaluation has a `state`, `current` or `superseded`. When a run has read an image's record and its tags, a verdict it holds as current is marked `superseded` in two cases: the image record no longer lists that tag, or the tag was read and answered under another policy. It is kept whole, with only the state changed, so a stale pass cannot be read as the current one. A tag whose read failed supersedes nothing: not read is not evidence.
- **What is not built.** The evaluation's findings are not separate nodes; they are in `record`. With `history` Anchore returns earlier evaluations; they are not read.

Unobserved: whether this read makes Anchore compute an evaluation it has not cached, and how long that takes; `limits.run_time` bounds the run either way.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-image-policy-1 | One Verdict Per Tag And Policy | Implemented | Each full tag of an analyzed image the run reads has one `anchore_policy_evaluation` per policy, holding the verdict fields as returned and the response in `record`, joined to the image's host; a later read of the same tag and policy replaces the fields and writes no second node. | `tests/test_collector_policy.py::TestEvaluations` |
| req-anchore-image-policy-2 | The Read Names The Tag And Asks For The Base | Implemented | Every read carries `tag` and `base_digest=auto`, is a GET, and is repeated without the base parameter only on HTTP 400 or 422. | |
| req-anchore-image-policy-3 | An Unread Tag Is Recorded | Implemented | A failed read, or a response with no policy or no evaluation, is recorded under `policy:<digest>:<tag>`, writes no node, and leaves the image's findings and other tags as read. | `::TestNotRead` |
| req-anchore-image-policy-5 | A Replaced Verdict Is Superseded, Not Left Current | Implemented | A verdict held as current is marked `superseded`, every other field kept, when the image's record no longer lists its tag or the tag is read and answered under another policy; a tag whose read fails leaves the verdict held as it is. | `::TestEvaluations` |
| req-anchore-image-policy-4 | No Tag Is Nothing To Read | Implemented | An image Anchore lists no tag for has no evaluation, is not listed as not read, and is counted in the run's log. | |

### Base Image Attribution
----
RID: `req-anchore-base-image`

Status: `In Development`

A finding says whether the vulnerable package came with the image's base image or was added on top of it, and an image is joined to the images it was built on. Anchore works both out from the layers it holds; this plugin asks for them and records what it is told. Nothing here is derived from an SBOM: an SBOM lists what is in an image, not which layer each thing arrived in.

#### Implementation

Everything Anchore-shaped below is from the vendor's OpenAPI file (2.20.0) and not from a recorded response.

- **The read.** The image vulnerabilities read (`GET /images/{image_digest}/vuln/{vuln_type}`) is sent with `base_digest=auto`. The vendor's file: "If specified the vulnerabilities will indicate inheritance from the base image. Can specify `auto` to have the base image automatically calculated."
- **An instance that refuses the parameter.** If that read is answered with HTTP 400 or 422, it is made once more without the parameter. No other status is taken for a refusal: 401 and 403 are about who is asking, 404 about the image, and 408 and 429 about the moment. When the second read succeeds the findings are written without attribution and the image is recorded as not read under `base:<digest>`. Any other failure is not retried this way.
- **On the finding.** `inherited_from_base` as Anchore returned it, and `base_digest`, the base image the response names (its top-level `base_digest`), kept only when it is a `sha256` digest other than the image's own. With no base named, a `false` flag is stored as null: "not inherited" with nothing to compare against is not an observation. A `true` flag is kept, since it says some base held the package. The response's `base_image_problems` list is not stored.
- **Ancestors.** `GET /images/{image_digest}/ancestors` lists "the images that form the base layers of the image". For each entry whose `image_digest` is a `sha256` digest other than the image's own, one edge `BUILT_ON_IMAGE__anchore` from the image's host to the ancestor's host (`computing_core__host`, host type `oci-digest`). The entry's tags, layers and its `chosen_base_image` and `user_marked_base` flags are not stored: which ancestor is the base in use is the finding's `base_digest`, which a later read replaces, and an edge that said so would outlive a change of base.
- **The ancestor's host.** Where the grid has no host for an ancestor's digest, a stub is written: host type, digest and kind only. Nothing else is written for an ancestor: no findings, no documents and no inventory.
- **Scope.** What is outside the filters is not written (`req-anchore-scope-8`), and an ancestor is no exception. With `repository_prefixes` set, an ancestor is written only when one of the `tags` Anchore lists for it begins with a listed prefix; one with no such tag, or no tags, gets no host and no edge, and the run's log counts it. The split between base and application does not depend on the edge: the finding's `base_digest` and flag are written either way. An operator who wants the base images on the grid lists their repositories.
- **What Anchore can know.** Anchore names a base only among images it has itself analyzed. An image whose base Anchore never analyzed has no `base_digest`, no ancestors and null flags, which reads as unobserved and never as "has no base". The ancestors read failing is recorded under `ancestors:<digest>` and does not fail the image.

Unobserved, to settle on a real instance: what `auto` chooses when several ancestors exist; whether the response echoes `base_digest` when it used `auto`; what the flag holds when no base was found; and what an older instance does with the parameter.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-base-image-1 | The Base Is Asked For | Implemented | Every image vulnerabilities read carries `base_digest=auto`. | `test_the_read_asks_for_the_base_and_each_finding_says_which_and_whether` |
| req-anchore-base-image-2 | A Refused Parameter Does Not Cost The Findings | Implemented | HTTP 400 or 422 on that read is followed by one read without the parameter; its findings are written and `base:<digest>` is recorded as not read. Any other failure, 429 included, is not retried without the parameter. | |
| req-anchore-base-image-3 | Not Inherited Needs A Base | Implemented | With no usable `base_digest` in the response, a `false` `inherited_from_base` is stored as null and a `true` is kept; `base_digest` on the finding is null. | A base that is not a `sha256` digest, or is the image itself, is no base. |
| req-anchore-base-image-4 | Ancestors Are Edges | Implemented | Each ancestor Anchore lists is one `BUILT_ON_IMAGE__anchore` edge between image hosts; a second run writes no second edge; an entry naming no other image digest writes nothing. | |
| req-anchore-base-image-5 | An Unread List Is Not An Empty One | Implemented | An ancestors read that fails or is not a list is recorded as not read under `ancestors:<digest>`, writes no edge and leaves the image's findings as read; an empty list is recorded as read. | |
| req-anchore-base-image-6 | An Ancestor Obeys The Scope | Implemented | Nothing but a stub host and the edge is written for an ancestor; with `repository_prefixes` set, an ancestor with no tag inside them gets neither, and the finding's `base_digest` is still written. | |

### The Vendor Filter
----
RID: `req-anchore-vulnerability-filter`

Status: `Implemented`

Anchore's image vulnerabilities read takes a `vendor_only` parameter. The vendor's file (OpenAPI 2.20.0): "The image distribution vendor assessment of this vulnerability differs from NVD's assessment. The vendor has indicated that they do not intend to provide a fix. Such vulnerabilities will be excluded from results when this is set to True." Its default is `true`. Up to anchore-tap 0.5.2 the collector never sent it, so the instance applied that default, and a vulnerability the vendor will not fix (most often an old CVE in a Debian base image) was never read. Every finding on the grid then carried `will_not_fix` false or null, and a second reader of the same instance with the filter off held pairs the grid did not (George's field log, ANCHORE-8, 2026-12-15; anchore-tap#128).

Which of the two the grid holds is the operator's choice, stated in writing (explicit over silent defaults, George Q85c), never Anchore's default and never the plugin's.

#### Implementation

- **The setting.** `vulnerabilities.vendor_only` in the run configuration, a boolean, required, with no default (run configuration version 5). A version 4 configuration is refused until it states it, and the refusal names the setting.
- **The read.** Every image vulnerabilities read carries `vendor_only` as the setting states it, `true` or `false`, including the read made again without `base_digest` (`req-anchore-base-image-2`).
- **What lands.** With `false`, a vulnerability the vendor will not fix is read like any other and its finding carries `will_not_fix` true as Anchore returned it, so the two stay distinguishable on the grid. With `true`, none is read.
- **Resolution.** With `true`, a held finding whose `will_not_fix` is true is not withdrawn for being absent from the read: the filter hid it, so its absence is not an observation. It is left as it was and counted. With `false`, such a finding is withdrawn like any other when the read no longer reports it.
- **The record.** The scan run's `settings` carry `vulnerabilities.vendor_only` (`req-anchore-run-configuration-5`), and the run report has one `VULNERABILITY_FILTER` line naming the setting, the will-not-fix findings read, and the held ones left unobserved.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-vulnerability-filter-1 | The Filter Is Always Sent | Implemented | Every image vulnerabilities read sends `vendor_only` as the configuration states it, including the read retried without `base_digest`. | `test_collector_vendor_only.py::TestTheFilterIsSent` |
| req-anchore-vulnerability-filter-2 | The Setting Is Required | Implemented | Settings without `vulnerabilities.vendor_only` are refused by the schema; the 4→5 step refuses a version 4 configuration, naming the setting. | `test_collector_vendor_only.py::TestTheSettingIsRequired` |
| req-anchore-vulnerability-filter-3 | Will-Not-Fix Stays Distinguishable | Implemented | With `false`, a vulnerability the instance serves only without the filter lands with `will_not_fix` true. | Fixture: the fake instance leaves will-not-fix entries out unless the request sends `vendor_only=false`. |
| req-anchore-vulnerability-filter-4 | A Hidden Finding Is Not Resolved | Implemented | With `true`, a held finding with `will_not_fix` true that the read did not report is left as it was and counted under `will_not_fix_unobserved`. | `test_collector_vendor_only.py::TestResolution` |
| req-anchore-vulnerability-filter-5 | The Run Says Which | Implemented | The scan run records the setting and the run report carries one `VULNERABILITY_FILTER` line with it and both counts. | |

### Runtime Inventory: Images In Use
----
RID: `req-anchore-inventory`

Status: `In Development`

Anchore's runtime inventory says which images are running, and where. Two Anchore agents (one for Kubernetes, one for ECS) report running containers to Anchore on a schedule, and Anchore keeps what was last reported and expires the rest: by default 120 days after an agent last reported it, or by overwrite per cluster and namespace. This requirement reads the flat list of images in use.

#### Implementation

`GET /inventories` (documented: items of `inventory_type` ecs or kubernetes, `context`, `image_tag`, `image_digest`, `created_at`, `last_updated`, `last_seen`; filters `inventory_type`, `image_digest`, `context`). One Anchore-specific type `anchore_runtime_image` (`anchore.area: runtime`), key `(scanner_key, inventory_type, context, image_digest)`, with the tag, the three timestamps, and an edge `OBSERVES_IMAGE__anchore` to the image host. The key is the digest, not the tag: the Kubernetes agent can fill a missing tag with the digest, so a tag can be synthetic. An item with no digest makes no node and is counted as unobserved on the run. A record that disappears from Anchore is not proof that a workload stopped; it may be expiry or an agent outage, so the plugin stores `last_seen` and never closes or deletes on absence.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-inventory-1 | Keyed By Digest | Proposed | An image-in-use node is keyed by scanner key, inventory type, context and digest, and not by tag. | |
| req-anchore-inventory-2 | No Digest, No Node | Proposed | An inventory item with no digest creates no node; it is counted on the run. | |
| req-anchore-inventory-3 | Absence Is Not Stopped | Proposed | A record missing from a later read is not deleted or marked stopped; `last_seen` is the only age signal. | |
| req-anchore-inventory-4 | Joined To The Image Host | Proposed | Each node has `OBSERVES_IMAGE__anchore` to the `oci-digest` image host. | |

### Shared Nodes With Provider Collectors
----
RID: `req-anchore-shared`

Status: `Proposed`

Anchore's runtime inventory describes things other plugins collect from the source of record: `aws_core` collects ECS clusters, services, tasks and containers and EKS clusters from AWS itself. Anchore sees a subset of what that collector sees, as its agents last reported it, and sometimes sees a thing first. Where the two describe the same thing they share one node, and **the provider collector wins**, because it reads the source of record (ruled 2026-11-09, maintainer). By default this plugin only links to a provider-owned node. An operator may also let it create the ones the grid does not have yet (`create.ecs`, `req-anchore-scope`), so that what Anchore has seen is on the grid before the provider's collector next runs, or where it does not run at all.

#### Implementation

**Always: link, never write.** For a type a provider collector collects (the `aws_core` ECS and EKS types), this plugin never sets out to write a field of a node that exists: a node it finds is linked and left alone. With `create.ecs` on there is one way that can still happen, the race in rule 1 below, and the acceptance criteria say so. Where Anchore reports the owner's natural key (the ARN of an ECS container), it looks the node up by that exact string and, when found, draws its own edge to it (`RUNS_IMAGE__computing_core` from the container to the image host) and nothing else. Where it does not (an EKS cluster, for which Anchore reports only a name), no lookup is made and nothing is linked (`req-anchore-inventory-kubernetes-6`). A record whose node is not found is counted on the run as unresolved; the observation is on the grid either way, in `anchore_runtime_image` (`req-anchore-scope-12`).

**`aws_core` is an optional dependency.** `depends_on` names it with `optional = true`; this plugin imports nothing from it beyond the entity types it looks up and, with `create.ecs`, writes. Where `aws_core` is not installed, the ECS join and any ECS creation are recorded on the run as not read, with the reason, and the run does not fail.

**With `create.ecs`: create what is absent.** Off by default. When on, for each ECS record that counts as running (`req-anchore-scope-4`) and is in scope, a node the grid does not hold is created with the fields Anchore reported and no others. The rules, and what each rests on:

1. **Only when absent, as far as a read can tell.** The plugin reads, then writes. That is not atomic: both collectors can see a node absent, and the later write then replaces the earlier one's fields. If Anchore's write is the later one, the provider's values, the container's name among them, are replaced by Anchore's until the provider's next run restores them; where the provider does not run again they stay replaced. tap has no insert-only write to close this (`unified-systems-com/tap#1071`), which is one reason the setting is off by default. The read-then-write carries `# WORKAROUND(unified-systems-com/tap#1071)`.
2. **Never updated.** A node this plugin created is not written again by this plugin, because it cannot yet tell its own fields from the provider's. Where no provider collector runs, such a node stays as first seen. `# WORKAROUND(unified-systems-com/tap#1172)`.
3. **Only what it read.** A created node omits every field Anchore did not report, so those stay untouched (`req-grid-node-observation`), and never carries `configuration`. Tags Anchore reports (tasks and services) are written at creation and replaced whole by the provider's write; a tag only Anchore reports is discarded then (`unified-systems-com/tap#1171`).
4. **Names.** A cluster's and a service's name is the last segment of its ARN. A task has no name. An `aws_core` ECS container requires a name and Anchore reports none, so a created container is named by the last segment of its ARN, a placeholder the provider's run replaces. `# WORKAROUND(unified-systems-com/tap#1173)`.
5. **Not over a retirement, as far as can be told.** tap cannot yet look up a tombstone by natural key (`unified-systems-com/tap#1170`), so the plugin cannot see that the provider retired a node. The only guard is that a record must have been seen within `inventory_max_age_hours`; inside that window a container the provider has just retired can be created again as a new node. `# WORKAROUND(unified-systems-com/tap#1170)`.
6. **Which nodes.** Creation starts from the ECS containers the scope selected (`req-anchore-scope-4`, `-6`): in scope, and seen recently. Beyond those containers the plugin creates only their ancestors: the task a selected container names in `task_arn`, the service that task names in `service_arn`, and the cluster that task or service names in `cluster_arn`. A task or service that no selected container leads to is not created, however many `/ecs-tasks` and `/ecs-services` return; those records carry no `last_seen` and no scope of their own.
7. **Containment edges.** For a node it creates, the plugin draws the owner's edges (`RUNS_SERVICE`, `RUNS_TASK`, `RUNS_CONTAINER`) to the nodes it can name by ARN. These edge types have plain identity, so an edge the provider also asserts between the same two nodes is the same edge, not a second one. The provider's edge-authority claim may propose removing one AWS does not report, and a task this plugin created can become a retirement candidate on the provider's next complete run; both are the provider winning.
8. **Dimensions.** A created node carries the dimensions the provider's own collector stamps, so it does not look foreign: the model's `DEFAULT_DIMENSIONS` (the cloud dimension, under whatever name the installed `aws_core` gives it), and the region and the account, read from the node's ARN (`arn:partition:service:region:account:resource`): the region is its fourth colon-separated field and the account its fifth. It never carries `anchore.area`. `aws_core` renamed the two dimensions and kept their nodes (`aws_account` to `aws.account`, `aws_region` to `aws.region`). The name used is the newest one the installed `aws_core` package's own dimension seed declares, and the older name where that seed declares neither or does not exist. It is read from the package and not from the grid's Dimension table, because the package is the code a run executes against and the table lags it between a migration and the next boot. `aws.account` means the account that owns the resource, which for an ECS node is the account in its own ARN, never the account of the Anchore instance that saw it.
9. **Only well-formed ECS ARNs, and only consistent ones.** Anchore is a second-hand source, and a node created here will look like one AWS reported. So before anything is created: each ARN must be an ECS ARN of the kind its node needs (`arn:<partition>:ecs:<region>:<12-digit account>:container/...`, `task/...`, `service/...` or `cluster/...`); its partition must be `aws` or `aws-<words>` and its region words then a number, as `us-gov-west-1`; it must be no longer than the 512 characters the provider's types hold, with no path name over 255; its resource path must be names of letters, digits, hyphens and underscores separated by single slashes, with no empty segment; a container's task, and that task's service and cluster, must carry the same partition, region and account as the container; where a task and its service each name a cluster, they must name the same one; and where `aws_account_ids` is set, that account must be a listed one. A record that fails any of these creates nothing, neither it nor its ancestors, and is counted on the run.
10. **No EKS cluster.** Anchore reports a cluster name and no ARN, so an EKS cluster is never created.

**Concerns to recognise in the field.** `create.ecs` accepts hazards the missing tap capabilities would have closed (confirmed 2026-11-09, maintainer, with the review's objections on record in `anchore-tap` pull request 28). They are listed here by what an operator would see, so one met in the field can be traced to its cause:

| what you would see | cause | rule | tracked in |
| --- | --- | --- | --- |
| An `aws_core` ECS container whose name is the last segment of its ARN, or whose fields are fewer than its neighbours'. | Anchore created it and the AWS collector has not written it since; or both saw it absent and Anchore's write landed second. | 1, 4 | `unified-systems-com/tap#1071`, `#1173` |
| An ECS node whose values match what Anchore reported long ago and no longer match AWS. | Anchore created it, never updates it, and no AWS collector runs for that account. | 2 | `unified-systems-com/tap#1172` |
| A container the AWS collector retired is live again as a new node with a new id. | Anchore saw it within `inventory_max_age_hours` and could not see the tombstone. | 5 | `unified-systems-com/tap#1170`, `unified-systems-com/aws-core-tap#211` |
| Tags on a task or service that were there after Anchore's run are gone after the AWS collector's. | The AWS collector's write replaces the whole tag map; a tag only Anchore reported is discarded. | 3 | `unified-systems-com/tap#1171` |
| A stopped ECS container created as a node although Anchore had not seen that container recently. | Freshness is borrowed from the inventory item for the container's context and image, and another container of the same image in that context was seen recently (`req-anchore-scope-4`). | 5 | open question 3 of `req-anchore-scope` |
| An ECS node with a field history showing this plugin's batch after the AWS collector's. | The read-then-write race: Anchore replaced a node the provider created in between. | 1 | `unified-systems-com/tap#1071` |

A node's field history and provenance say which collector wrote each value and when; that is where to look first. Turning `create.ecs` off stops new cases and repairs none.

**Time.** The three-level time update is unfinished, so for now: `last_seen` from Anchore is stored as reported and is source evidence; the run's own start time is collection time and lives on the scan run; nothing is written to stand for grid time.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-shared-1 | Found Nodes Are Not Written | Proposed | A node of a provider-collected type that this plugin's lookup finds is linked and no field of it is written, whatever the settings. | With `create.ecs` on, a node the provider creates between the lookup and the write is not protected by this (`-5`). |
| req-anchore-shared-2 | Link When Found | Proposed | A record whose provider-owned node exists gets this plugin's edge to that node and changes nothing on it. | |
| req-anchore-shared-3 | Unresolved Is Counted | Proposed | With `create.ecs` false, a record whose provider-owned node does not exist is counted on the run as unresolved and does not fail it. | |
| req-anchore-shared-4 | Optional Dependency | Proposed | `depends_on` names `aws_core` as optional; without it the ECS join and ECS creation are recorded as not read, with the reason. | |
| req-anchore-shared-5 | Creation Is Opt-In And Absent At Lookup | Proposed | With `create.ecs` true, a selected ECS container whose node the lookup does not find is created with the fields Anchore reported and the two this section derives from its ARN (the placeholder name of rule 4 and the dimensions of rule 8), and no others; one it finds is linked and not written. The lookup and the write are not atomic, and a test states the interleaving in which this plugin's write replaces a node the provider created in between. | Supersedes the earlier gate on tap capabilities, by the maintainer's ruling. `unified-systems-com/tap#1071`. |
| req-anchore-shared-12 | Only Well-Formed, Consistent ARNs | Proposed | A node is created only from an ECS ARN of the right resource kind whose partition, region and account match the selected container's, and, where `aws_account_ids` is set, whose account is listed; any other record creates nothing and is counted. | Anchore's records are second-hand; a created node looks provider-collected. |
| req-anchore-shared-11 | Only Ancestors Of Selected Containers | Proposed | A task, service or cluster is created only when a selected ECS container leads to it by ARN (`task_arn`, then `service_arn` and `cluster_arn`); no other record from `/ecs-tasks` or `/ecs-services` creates a node. | |
| req-anchore-shared-13 | Key Field Names Come From The Owning Type | Implemented | The name of a key field on a type this plugin writes but does not own (the field beside `stable_id` on a `computing_core` host and cluster; the field an `aws_core` ECS type keeps its own ARN in) is read from that type's natural key at run time, by the role the field plays and not its position. No such name is written in this plugin's source. A key of another shape is refused with an error naming the type. | So one release works across `computing_core`'s move of the host's and cluster's issuer onto a dimension and `aws_core` renames `<kind>_arn` to `arn`. The first landed as a dimension, not a field (tap#1355): a host is keyed by the `tap.computing.host_type` dimension and `stable_id`, a cluster by `tap.computing.kubernetes_cluster_type` and `stable_id`. The entry is read from the type's key in either form: a key reference spells it as the type declares it, and a node carries a dimension entry in its dimensions and never in its fields; a lookup and a composed spine key go through core's own functions. Checked 2026-11-24 with the whole suite passing on both forms. A field that holds another resource's ARN, such as a task's `cluster_arn`, is not a key and is still named. `tests/test_keys.py`. |
| req-anchore-shared-6 | Created Nodes Are Not Updated | Proposed | A node this plugin created in an earlier run is treated as existing: linked, never rewritten. | `unified-systems-com/tap#1172`. |
| req-anchore-shared-7 | Placeholder Name | Proposed | A created ECS container's name is the last segment of its ARN. | `unified-systems-com/tap#1173`. |
| req-anchore-shared-8 | The Provider's Dimensions | Proposed | A created node carries the provider's cloud dimension from the type's defaults, and its region and owning account under the names the installed `aws_core` declares for them (`aws.region` and `aws.account`, or `aws_region` and `aws_account` on an `aws_core` from before the rename), as the provider's collector would stamp them (not `cloud`, which duplicated `tap.cloud` and was retired by the maintainer's ruling of 2026-11-12, relayed by the `aws_core` owner's session), the region from the fourth field of its ARN and the account from the fifth, and no Anchore dimension. | Values confirmed with the `aws_core` maintainers' session, 2026-11-09; not yet compared against a collected node. |
| req-anchore-shared-9 | Workarounds Are Marked | Proposed | Each of rules 1, 2, 4 and 5 has a `WORKAROUND` comment naming its issue at the code that implements it. | `unified-systems-com/tap#1169`. |
| req-anchore-shared-10 | Time Is Provisional | Proposed | Anchore's `last_seen` is stored as reported; no grid-time value is invented. | Revisit with the three-level time update. |

#### Open questions

1. What `optional = true` gives at run time when `aws_core` is absent: whether the type lookup fails cleanly or the plugin must guard it.
2. What identifies an EKS cluster from Anchore's side: an operator setting that maps an Anchore context to a cluster ARN, a node label that carries the account and region, or something a recorded response shows.
3. Once `aws_core` retires stopped containers (`unified-systems-com/aws-core-tap#211`), how often does rule 5's window bring one back, and is that tolerable until `unified-systems-com/tap#1170` exists?

### Runtime Inventory: Kubernetes
----
RID: `req-anchore-inventory-kubernetes`

Status: `In Development`

The Kubernetes side of the runtime inventory: the namespaces, nodes, pods and containers the Anchore Kubernetes agent reported, joined to the image each container runs. This is the first time TAP meets Kubernetes, so the vocabulary is built in `computing_core` next to its other container-level nodes and edges, guided by what Anchore needs (`req-computing-core-kubernetes`). No other collector reads Kubernetes, so this plugin creates these nodes and keeps them current: each run writes the fields Anchore reported and omits every other. It does so when `create.kubernetes` is true, the default, and only for records that are in scope and count as running (`req-anchore-scope`). Anything specific to EKS is `aws_core`'s.

#### Implementation

Reads `GET /kubernetes-namespaces`, `/kubernetes-nodes`, `/kubernetes-pods` and `/kubernetes-containers` (documented; each takes a required `page` and an optional `page_size`, default 1000). By the vendor's file they carry: namespace (uid, name, labels, annotations, last seen); node (uid, name, labels, annotations, last seen); pod (id, name, labels, annotations, node id, namespace id, last seen); container (id, name, pod id, context, image tag, image digest). Two things follow from those shapes. Only a container carries a `context`, so the walk starts from containers: a container leads to its pod, the pod to its namespace and node, and the container's context names the cluster; a namespace or node that no in-scope container leads to is not written. And only a pod carries `last_seen`, so a container counts as running when its pod was seen within `inventory_max_age_hours`. The node record carries none of the kubelet's version fields (kernel, kubelet, kube-proxy, container runtime, architecture): those are in what Anchore's agent sends to Anchore, not in what this API returns, so `computing_core`'s node version fields stay unobserved from this source. All four lists must be read whole, or no Kubernetes object is written. The types, keys and edges are `computing_core`'s: a cluster keyed by its cluster type and `stable_id`, a namespace, a pod and a node keyed by the uid Kubernetes assigned, and a container keyed by its pod's uid and its name, with the runtime's container id and the image reference as fields. This plugin declares no Kubernetes type of its own, and its reads wait for the `computing_core` release that carries them. The cluster is written under the cluster type `kube-system-uid` when the report includes the namespace named `kube-system`, whose uid is the cluster's identifier. Otherwise all this plugin has is the name configured on Anchore's agent, and a bare name is not safe as a key: two Anchore instances can each have a cluster called `prod`, and under one shared cluster type they would become one cluster node. So the fallback cluster type is `anchore-inventory`, and its `stable_id` is the scanner key and the configured name together, as a compact JSON array: unique per Anchore instance and account, and never equal to another scanner's. `computing_core`'s list of cluster types gains this value in the change that first writes it. A container's `RUNS_CONTAINER` edge is drawn from the pod whose uid the container carries; `computing_core` does not check that, so the collector must. Each node gets a `host` row (host type `kubernetes-node-uid`, the node's uid and name) where the grid has none, joined by `BACKED_BY_HOST`. The cluster's own `kube-system` uid is found from the lists themselves: it is the namespace of the pods whose containers carry the context `<cluster>/kube-system`, and it is used only when exactly one such namespace is reported for that cluster name. A cluster that is an EKS cluster belongs on the `aws_core` EKS cluster, but Anchore reports only a cluster name, and an EKS name is unique only within one AWS account and region, so a name match does not establish which cluster it is. No link is drawn on a name alone: the cluster is counted on the run as unlinked, and no EKS cluster is created by this plugin. What shared identifier would establish the link is open (`req-anchore-shared`, open question 4). A namespace's, node's and pod's annotations are stored as reported, less a short list of excluded keys (`req-anchore-inventory-kubernetes-5`, ruled 2026-11-11: what an upstream reports is kept). The excluded keys are the ones `computing_core` refuses on write, today `kubectl.kubernetes.io/last-applied-configuration`, under which `kubectl apply` records the whole applied object and so any secret value written into it, plus any the operator lists in `annotation_excluded_keys`. An excluded key is left out before the write, because `computing_core` would refuse the whole object otherwise, and the scan run names each key left out and never its value. Any other annotation is stored whatever it holds; an operator who keeps secrets in annotations lists those keys. Labels are stored. The vendor's schema declares the nodes and pods list responses under a wrapper key named `namespaces`, which looks like a copy of the namespaces response; the real key is unobserved, and the contract tests are where the correction lands.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-inventory-kubernetes-1 | The Chain | Proposed | A container reaches its pod, its namespace, its node and its image host by `computing_core` edges. | |
| req-anchore-inventory-kubernetes-10 | The Walk Starts From Containers | Proposed | Only objects an in-scope container leads to are written; a container whose pod Anchore does not list, or that names no usable name or context, is counted and not written. | Only a container record carries a context. |
| req-anchore-inventory-kubernetes-11 | All Four Lists Or Nothing | Proposed | If any of the four lists cannot be read whole, no Kubernetes object is written and the run says why. | |
| req-anchore-inventory-kubernetes-12 | Node Versions Are Unobserved | Proposed | No node version field is written from this source; the API's node record does not carry them. | To be checked against a recorded response. |
| req-anchore-inventory-kubernetes-13 | Identifiers Under Either Name | Implemented | A namespace's and a node's identifier is read from `uid` or, where the record has none, from `id`; a pod's from `id` or `uid`; a pod's namespace and node references from `namespace_id` / `node_id` or `namespace_uid` / `node_uid`; a container's pod reference from `pod_id` or `pod_uid`. Where a record carries both names the vendor's is used. An identifier that is not a UUID never keys a cluster under `kube-system-uid`. | Observed on a real instance (maintainer, 2026-11-10). Namespaces: `account_name`, `annotations`, `cluster_name`, `id`, `labels`, `last_seen`, `name`; no `uid`. Nodes: no `uid` either, no `cluster_name`, and the list comes under `nodes` where the vendor's file says `namespaces`. Pods: the fields match the file, the list comes under `pods` where the file says `namespaces`, and `node_id` is null for a pod not yet scheduled, which is written with no node edge. Containers: match, plus an undeclared `last_seen`, which is not used: a container still counts as running by its pod's. The contract checks the node and pod records under either wrapper key (`req-anchore-contract-extract-5`). The namespace `id` is a plain UUID (maintainer, 2026-11-10), which is the shape of a Kubernetes UID; that it equals the UID `kubectl` shows has not been compared. The UUID check keeps a value of any other shape from keying a cluster. |
| req-anchore-inventory-kubernetes-2 | Identity Is The Reported Uid | Proposed | A namespace, pod and node are keyed by the uid Anchore reports and a container by its pod's uid and its name, never by a display name or the runtime's container id. | `req-computing-core-kubernetes`. |
| req-anchore-inventory-kubernetes-7 | Cluster Type From The Report | Proposed | The cluster is written under `kube-system-uid` when the report carries the `kube-system` namespace (exactly one uid, each confirmed by a namespace record of that name; a `kube-system` context over any other or unlisted namespace sends the cluster to the fallback), and otherwise under `anchore-inventory` with the scanner key and the configured name as its `stable_id`; two scanners reporting the same cluster name under the fallback produce two cluster nodes. | A bare name under a shared cluster type would merge unrelated clusters. |
| req-anchore-inventory-kubernetes-8 | Container Drawn From Its Own Pod | Proposed | Every `RUNS_CONTAINER` edge the collector draws comes from the pod whose uid equals the container's `pod_uid`. | `unified-systems-com/tap#1174`. |
| req-anchore-inventory-kubernetes-9 | Only When Enabled And Running | Proposed | Kubernetes objects are written only when `create.kubernetes` is true and only for in-scope records seen within `inventory_max_age_hours`. | `req-anchore-scope-4`, `-13`. |
| req-anchore-inventory-kubernetes-3 | Wrapper Key Observed | Proposed | The parser's wrapper keys for the nodes and pods responses are set from a recorded response, not from the vendor schema. | |
| req-anchore-inventory-kubernetes-4 | Vocabulary Lives In computing_core | Proposed | No Kubernetes node or edge type is declared by this plugin; they are released in `computing_core` first. | Replaces the provisional `anchore_k8s_*` types. |
| req-anchore-inventory-kubernetes-5 | Annotations Less Excluded Keys | Implemented | A namespace's, node's and pod's annotations are stored as reported, less the keys `computing_core` refuses and the operator's `annotation_excluded_keys`. Each key left out is named on the scan run, never its value. A record with no annotation map leaves the stored map alone. With a `computing_core` that has no annotation field, none is written and the run says so. | Ruled 2026-11-11, replacing the allowlist. `tests/test_collector_kubernetes.py`, `tests/test_anchore_kubernetes.py::TestAnnotations`. The same setting governs application annotations. |
| req-anchore-inventory-kubernetes-6 | No EKS Link On A Name Alone | Proposed | A cluster is not linked to an `aws_core` EKS cluster by name match alone, and none is created; it is counted on the run as unlinked. | Anchore reports no ARN; EKS names repeat across accounts and regions. |

### Runtime Inventory: ECS
----
RID: `req-anchore-inventory-ecs`

Status: `Proposed`

The ECS side: the containers the Anchore ECS agent reported, linked to the `aws_core` containers the AWS collector wrote, by ARN, and created where the grid has none when the operator has enabled it, under `req-anchore-shared`.

#### Implementation

Reads `GET /ecs-containers` (documented; required `page`, optional `page_size`). There is no cluster list: the cluster is the `cluster_arn` or `context` on those records. For each in-scope ECS container Anchore reports (ARN, task ARN, context, image tag, image digest), the plugin looks up the `aws_core` ECS container by ARN and, when found, writes `RUNS_IMAGE__computing_core` from it to the image host. It writes nothing on the container. An ARN with no matching node is counted on the run as unresolved, unless `create.ecs` is true. The image host is written with its digest and kind when the grid has none, for an image Anchore has never analyzed as well as for one it has; such an image carries no findings and is recorded as having no verdict (`req-anchore-states-4`).

With `create.ecs` true the plugin also reads `GET /ecs-tasks` and `/ecs-services` (documented; same paging), and creates the nodes the grid does not hold for the selected containers and for the tasks, services and clusters those containers lead to, and no others (`req-anchore-shared`, rule 6). A task carries its ARN, cluster, service, task definition and tags; a service its ARN, cluster and tags. With `create.ecs` false those two reads are not made.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-inventory-ecs-1 | Join By ARN | Proposed | An Anchore ECS container is joined to the `aws_core` container with the same ARN, and no existing `aws_core` node is changed by this plugin. | `req-anchore-shared-1`. |
| req-anchore-inventory-ecs-2 | Unresolved Is Counted | Proposed | With `create.ecs` false, an ARN with no matching node is counted as unresolved on the run and does not fail it. | |
| req-anchore-inventory-ecs-5 | Tasks And Services Only When Creating | Proposed | `/ecs-tasks` and `/ecs-services` are read only when `create.ecs` is true. | |
| req-anchore-inventory-ecs-3 | Image Edge From The Container | Proposed | A resolved container gets `RUNS_IMAGE__computing_core` to the image host. | |
| req-anchore-inventory-ecs-4 | Unanalysed Image Still Known | Proposed | A running image Anchore never analyzed gets an image host with only what Anchore knows and no findings. | |

### Hosted And On-Prem Differences
----
RID: `req-anchore-differences-ledger`

Status: `Proposed`

The plugin targets the hosted service first and must work on-prem. The difference between them is kept as a ledger, and no row says the two are the same until it has been observed on both. Today neither is observed (the trial instance is requested), so every row is documented, secondary or unknown.

#### Implementation

The ledger below is the spec's section and is refreshed from the trial and from the self-test of each run (`req-anchore-selftest`). Basis: *documented* is Anchore's docs or the OpenAPI file; *secondary* is third-party text; *unknown* needs the trial.

| # | Area | On-prem (self-hosted) | Hosted SaaS | Basis |
| --- | --- | --- | --- | --- |
| 1 | Base URL | `http(s)://<host>:<port>/v2`; the docs example uses port 8228 | unknown | on-prem documented |
| 2 | API version | customer-chosen release; a chart note says v5.0.0 broke API endpoints | presumably current | secondary |
| 3 | Version probe | `GET /system` and `/status` should report it | unknown | to observe |
| 4 | Two path families | `/applications/...` and `/apps/...` for application versions | unknown which is live | documented; which is current unknown |
| 5 | Auth | Basic, API key (user `_api_key`), OAuth2 bearer | unknown; SSO users may need API keys enabled | on-prem documented |
| 6 | Account scoping | `x-anchore-account` header for cross-account reads | may be single-account | unknown |
| 7 | Feeds | Data Syncer hourly; air-gapped by manual sync | vendor-managed (assumed) | on-prem documented |
| 8 | Feed freshness | `/system/feeds` | unknown | to observe |
| 9 | Admin surface | `/system/*`, `/accounts*`, services, configuration | likely restricted or absent | unknown |
| 10 | Analysis mode | centralized or distributed; malware needs centralized | unknown | documented; hosted unknown |
| 11 | TLS | private CA likely; plain HTTP is allowed and warned (`req-anchore-connection-4`) | public CA likely | assumed |
| 12 | Rate limits and paging caps | none documented | unknown | to observe |
| 13 | Runtime inventory | Kubernetes and ECS endpoints | unknown | to observe |
| 14 | GraphQL reports | `/v2/reports/graphql`, can lag REST | unknown | documented |

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-differences-ledger-1 | No Same Without Observation | Proposed | A ledger row says the two are the same only when it cites an observation on both. | |
| req-anchore-differences-ledger-2 | Refreshed From The Trial | Proposed | The first trial session replaces each "unknown" with an observation or leaves it unknown with a note. | |

### FIPS Posture
----
RID: `req-anchore-fips`

Status: `Proposed`

The plugin runs in a FIPS-mode TAP deployment. It needs only `requests`, which is already a direct dependency of core (`requests>=2.34.2,<3`), and the standard library; TLS goes through system OpenSSL.

#### Implementation

The manifest declares `[fips] status = "compatible"` after `validate_plugin --strict` reports no non-validated crypto provider. No native binary ships (AnchoreCTL is not used). If a dependency later introduces one, the declaration changes to `uses-nonvalidated` with a reason, in the same change. TLS is performed by system OpenSSL through Python's `ssl` module. The root certificates it trusts are, by default, the `certifi` bundle that `requests` ships with and not the operating system's store (the environment's CA settings are ignored by design); an instance behind a private CA, or a deployment that must trust only a chosen set, names a PEM file as `ca_bundle` in its envelope. Whether the default bundle is acceptable in a FedRAMP deployment is a deployment decision, to be recorded in the differences ledger.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-fips-1 | Declared Compatible | Proposed | The manifest declares `[fips]` as compatible and `validate_plugin --strict` agrees. | |
| req-anchore-fips-2 | No Native Binary | Proposed | The wheel ships no binary and calls none. | |

### Coverage Of Anchore's API
----
RID: `req-anchore-coverage`

Status: `In Development`

The maintainer's target (2026-11-11): import everything Anchore holds about artifacts and running containers into the grid. The default for a read is yes: read it and find it a home. A read is left out only for a stated reason. Administration of Anchore itself (accounts, users, permissions, notifications, system settings) is out of scope, and four exclusions stand by ruling: secret-search results, retrieved file contents, the account, user and permission administration endpoints (`/accounts`, `/user`, `/rbac-manager`, `/my-user-groups`), and registry settings. One read with a similar name is not among them and is landed: `/account`, by which the probe reads the name of the credential's own account and refuses to go on if it is not the one configured (`req-anchore-probe-4`). It lists no user and no permission.

This section is how the target is measured. It is generated from three committed files: the vendor's OpenAPI file, the collector's manifest of what it reads, and `contract/coverage.json`, which gives each excluded read its reason. The target is hit when nothing is planned.

<!-- coverage:begin (generated by tap_plugin.anchore.contract.coverage; do not edit by hand) -->

Anchore's API (the committed vendor file) has 247 reads. 22 are landed, 50 are planned and 175 are excluded. The target is hit when none is planned.

**Planned: not yet read.**

| read | note |
| --- | --- |
| `/alerts/compliance-violations` |  |
| `/alerts/compliance-violations/{uuid}` |  |
| `/alerts/summaries` |  |
| `/apps` |  |
| `/apps/{app_id}` |  |
| `/apps/{app_id}/versions` |  |
| `/apps/{app_id}/versions/{version_id}` |  |
| `/apps/{app_id}/versions/{version_id}/assets` |  |
| `/apps/{app_id}/versions/{version_id}/assets-by-package` |  |
| `/apps/{app_id}/versions/{version_id}/assets/{asset_id}` |  |
| `/apps/{app_id}/versions/{version_id}/assets/{asset_id}/sbom` |  |
| `/apps/{app_id}/versions/{version_id}/packages` |  |
| `/apps/{app_id}/versions/{version_id}/packages-by-vulnerability` |  |
| `/apps/{app_id}/versions/{version_id}/policy/findings/all` |  |
| `/apps/{app_id}/versions/{version_id}/policy/findings/packages` |  |
| `/apps/{app_id}/versions/{version_id}/policy/findings/vulnerabilities` |  |
| `/apps/{app_id}/versions/{version_id}/policy/status` |  |
| `/apps/{app_id}/versions/{version_id}/vulnerabilities` |  |
| `/apps/{app_id}/versions/{version_id}/vulnerability-annotations` |  |
| `/apps/{app_id}/versions/{version_id}/vulnerability-annotations/{vulnerability_annotation_id}` |  |
| `/archives` |  |
| `/archives/images` |  |
| `/archives/images/{image_digest}` |  |
| `/artifact-relationships` |  |
| `/artifact-relationships/{relationship_id}` |  |
| `/artifact-relationships/{relationship_id}/diffs/sbom` |  |
| `/corrections` |  |
| `/corrections/{uuid}` |  |
| `/images/{image_digest}/content-summary` |  |
| `/images/{image_digest}/content/files` | every file of every image: very large; how to land it is undecided |
| `/images/{image_digest}/content/java` |  |
| `/images/{image_digest}/content/licenses` |  |
| `/images/{image_digest}/content/{content_type}` |  |
| `/images/{image_digest}/metadata/{metadata_type}` |  |
| `/images/{image_digest}/stig` |  |
| `/images/{image_digest}/stig/{evaluation_uuid}/file` |  |
| `/images/{image_digest}/vex/cyclonedx-json` |  |
| `/images/{image_digest}/vex/openvex` |  |
| `/images/{image_digest}/vuln-annotations/{vuln_annotation_uuid}` |  |
| `/policies` |  |
| `/policies/{policy_id}` |  |
| `/sources` |  |
| `/sources/{source_id}` |  |
| `/sources/{source_id}/check` |  |
| `/sources/{source_id}/content-summary` |  |
| `/sources/{source_id}/content/{content_type}` |  |
| `/sources/{source_id}/sbom/cyclonedx-json` |  |
| `/sources/{source_id}/sbom/native-json` |  |
| `/sources/{source_id}/sbom/spdx-json` |  |
| `/sources/{source_id}/vuln/{vuln_type}` |  |

**Landed: the collector reads it.**

`/account`, `/ecs-containers`, `/ecs-services`, `/ecs-tasks`, `/images`, `/images/{image_digest}`, `/images/{image_digest}/ancestors`, `/images/{image_digest}/check`, `/images/{image_digest}/content/malware`, `/images/{image_digest}/sboms/cyclonedx-json`, `/images/{image_digest}/sboms/native-json`, `/images/{image_digest}/sboms/spdx-json`, `/images/{image_digest}/vuln-annotations`, `/images/{image_digest}/vuln/{vuln_type}`, `/inventories`, `/kubernetes-containers`, `/kubernetes-namespaces`, `/kubernetes-nodes`, `/kubernetes-pods`, `/status`, `/system`, `/system/feeds`.

**Excluded, by reason.**

| reason | reads |
| --- | --- |
| administration and operation of Anchore, not a fact about an artifact or a running container | 79: `/actions`, `/event-types`, `/events`, `/events/{event_id}`, `/health`, `/jobs/export-apps-by-vulnerability` and 73 more |
| export jobs and their files: operation of Anchore and bulk downloads (ruled out) | 25: `/apps/{app_id}/downloads/{download_id}`, `/apps/{app_id}/jobs`, `/apps/{app_id}/jobs/add-container-image-asset`, `/apps/{app_id}/jobs/add-container-image-asset/{job_id}`, `/apps/{app_id}/jobs/add-imported-image-asset`, `/apps/{app_id}/jobs/add-imported-image-asset/{job_id}` and 19 more |
| administration of Anchore: accounts, users and permissions (ruled out, and personal data) | 23: `/accounts`, `/accounts/users`, `/accounts/{account_name}`, `/accounts/{account_name}/users`, `/accounts/{account_name}/users-with-roles`, `/accounts/{account_name}/users/{username}` and 17 more |
| staging of an upload in progress; the finished image or source is read under /images or /sources | 14: `/imports/images`, `/imports/images/{operation_id}`, `/imports/images/{operation_id}/analysis_result_manifest`, `/imports/images/{operation_id}/content-searches`, `/imports/images/{operation_id}/dockerfile`, `/imports/images/{operation_id}/file-contents` and 8 more |
| deprecated duplicate of /apps; to revisit if an instance serves only this family | 7: `/applications`, `/applications/{application_id}`, `/applications/{application_id}/versions`, `/applications/{application_id}/versions/{application_version_id}`, `/applications/{application_id}/versions/{application_version_id}/artifacts`, `/applications/{application_id}/versions/{application_version_id}/sboms/native-json` and 1 more |
| lists the names of the types the collector asks for; it holds no record | 5: `/images/{image_digest}/content`, `/images/{image_digest}/metadata`, `/images/{image_digest}/vuln`, `/sources/{source_id}/content`, `/sources/{source_id}/vuln` |
| a count or lookup derived from records the collector reads itself | 4: `/query/images/by-package`, `/query/vulnerabilities`, `/summaries/image-counts`, `/summaries/image-tags` |
| secret-search and retrieved-file results are secret material (ruled out) | 3: `/images/{image_digest}/artifacts/file-content-search`, `/images/{image_digest}/artifacts/retrieved-files`, `/images/{image_digest}/artifacts/secret-search` |
| the same record as its entry in the list the collector reads | 3: `/kubernetes-namespaces/{namespace_id}`, `/kubernetes-nodes/{node_id}`, `/kubernetes-pods/{pod_id}` |
| archive rules are administration of Anchore | 2: `/archives/rules`, `/archives/rules/{rule_id}` |
| registry settings hold credentials (ruled out) | 2: `/registries`, `/registries/{registry}` |
| the output of an operator-defined report, derived from records read elsewhere | 2: `/reporting/reports/global/scheduled-query-results/{result_uuid}`, `/reporting/scheduled-query-results/{result_uuid}` |
| the same document as its JSON form in another encoding | 2: `/images/{image_digest}/vex/cyclonedx-xml`, `/images/{image_digest}/vuln/{vuln_type}/cyclonedx-xml` |
| bulk file download (ruled out) | 1: `/downloads/{download_id}` |
| download of the STIG profile database, a bulk file; an image's STIG results are /images/{image_digest}/stig | 1: `/stig-profiles` |
| the API root; it names the service and holds no record | 1: `/` |
| the vulnerability list the collector reads, in another format | 1: `/images/{image_digest}/vuln/{vuln_type}/cyclonedx-json` |

<!-- coverage:end -->

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-coverage-1 | Every Read Is Accounted For | Implemented | Each GET of the committed vendor file is exactly one of landed, planned or excluded; landed is decided by the collector's manifest and nothing else. | `tests/test_contract_coverage.py` |
| req-anchore-coverage-2 | An Exclusion States Its Reason | Implemented | Every excluded read carries a non-empty reason from `contract/coverage.json`; a rule with no reason, or a status other than planned or excluded, is refused. | |
| req-anchore-coverage-3 | The Table Is Generated | Implemented | The section between the coverage markers is what `tap_plugin.anchore.contract.coverage` prints; a test fails when it is stale, so a read cannot be added or dropped without the table moving. | |
| req-anchore-coverage-4 | The Ruled Exclusions Hold | Implemented | No read under `/accounts`, `/user`, `/rbac-manager`, `/my-user-groups` or `/registries`, and no secret-search, retrieved-file or file-content read at any depth, is landed or planned. `/account`, the probe's read of the credential's own account name, is the one account path landed. | The families are the maintainer's ruling of record. |

### Dimensions
----
RID: `req-anchore-dimensions`

Status: `Implemented`

A dimension is a declared thing on the grid: it has a Dimension node, and once the grid's dimension map is keyed by that node (`unified-systems-com/tap#711`) a key with no node is refused. Dimension nodes are never created on first sight. So this plugin declares a node for every key it stamps, in `grift/dimension.grift.json`, which install applies.

It stamps two keys, both only on its own node types. `anchore.area` is a type default with a short fixed set of values. `anchore.instance` is set per node by the collector to the node's scanner key, so its values are open: one per Anchore instance and account. It repeats a fact every Anchore node already carries in its key, on purpose: a field identifies one node, and a dimension scopes many, which is what a page filter, and later an access rule or a removal by scope, works on. The maintainer ruled both the dimension and the rule that a plugin stamps its own dimensions only on its own nodes (2026-11-12).

**Scope dimensions.** Three dimensions that `computing_core` declares say which image, cluster and namespace a node belongs to, so that "everything about this image" or "everything in this namespace" is a filter and not a walk over thousands of edges into one node. The maintainer ruled all three on 2026-11-12. The value is always the scoping object's own natural key exactly as the grid stores it on its spine, composed by the grid's own function (`tap_grid.natural_key.compose_natural_key`) and never by a second recipe here.

- `tap.computing.host` goes on this plugin's own nodes that are about one image: a finding and a VEX annotation whose scope is an image, Anchore's image record, a policy evaluation and a running-image observation. Its value is the image host's key. A finding on a source, an annotation on an application version, a scanner and a scan run are about no one image and carry none.
- `tap.computing.kubernetes_namespace` and `tap.computing.kubernetes_cluster` go on the Kubernetes namespace, pod and container nodes this plugin writes. These are `computing_core`'s dimensions on `computing_core`'s types; this plugin stamps them because it is the only writer of those types today, and the grid deriving them is a later refinement. The scopes are read from the containment edges the same run staged, so a pod is scoped to the namespace the run says contains it. A pod whose namespace Anchore did not list gets neither.

The edges stay (`FOUND_ON_IMAGE`, `ANNOTATES_IMAGE`, `EVALUATES_IMAGE`, `RECORDS_IMAGE`, `OBSERVES_IMAGE`, and the containment edges). Removing the ones a dimension makes redundant is a separate decision, taken once the dimension is shown to answer the same questions.

A dimension is stamped only where its Dimension node is declared on the grid. On a grid without `computing_core`'s seed, or one older than the composing function, nothing is stamped and the run's log names what was left off. A dimension that is absent means unasserted, never "belongs to nothing".

The nodes this plugin writes of another plugin's type keep that plugin's dimensions. Where it creates an `aws_core` ECS node (`req-anchore-shared`), it stamps `aws_core`'s own keys, as `aws_core`'s collector would; the maintainer confirmed that on the same date.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-dimensions-1 | Every Key Has A Node | Implemented | Every dimension key in a model's defaults, in an edge definition, or stamped by the collector has a Dimension node in the plugin's seed, each with a fixed id and a description; `anchore.area`'s description names every value in use. | `tests/test_dimension_seed.py`. A key added without a node fails the test. |
| req-anchore-dimensions-2 | Instance On Own Nodes Only | Implemented | Every node of this plugin's own types that a run writes carries `anchore.instance` with its scanner key as the value, and no node of another plugin's type does. Ownership decides, not the presence of a field: an own node with no scanner key is refused. The rule is checked on the whole document at the one place a run produces it, whichever function built each node, and a document that breaks it is not written. | `tests/test_dimension_seed.py::TestInstanceDimension`. |
| req-anchore-dimensions-4 | Nodes Written Before This Dimension | Backlog | A node last written before this dimension existed gains it when a run next writes it. One that no run writes again (a finding already resolved, a withdrawn annotation, a superseded verdict) has only `anchore.area` until it is restamped. No restamping pass exists yet, so until it does a consumer of `anchore.instance` must treat a node without it as unscoped, not as belonging to no instance. | Nothing consumes the dimension yet. A restamp belongs with the grid's own dimension migration (`unified-systems-com/tap#711`), which rewrites every stored map. |
| req-anchore-dimensions-5 | The Image As A Scope | Implemented | Each node of this plugin's own types that is about one image carries `tap.computing.host`, equal to the image host's natural key as the grid stores it; a node about no one image carries none. | `tests/test_scopes.py`. The end-to-end test compares the stamped value with the host's own stored key. |
| req-anchore-dimensions-6 | Cluster And Namespace As Scopes | Implemented | A Kubernetes namespace, pod and container this plugin writes carries `tap.computing.kubernetes_namespace` and, where the run wrote the cluster, `tap.computing.kubernetes_cluster`, each equal to that object's stored natural key and read from the containment edges of the same run. | `tests/test_scopes.py`. |
| req-anchore-dimensions-7 | Only Declared Dimensions | Implemented | A scope dimension with no Dimension node on the grid is not stamped, and the run's log names it. | `tests/test_scopes.py::TestAgainstTheGrid::test_with_no_dimension_declared_nothing_is_stamped_and_the_run_says_so`. |
| req-anchore-dimensions-8 | A Missing Provider Dimension Costs Only ECS Creation | Implemented | On a grid that requires declared dimensions, if any dimension a created `aws_core` ECS node would carry cannot be resolved, no ECS node is created, the scope is recorded as not read with the missing names, and the rest of the run is written. The grid's own resolver is asked, so the answer is the one the write would get. | Such a grid refuses a batch naming an unresolvable key, and refuses it whole, so without this one old `aws_core` would cost a run its findings. `tests/test_collector_ecs_create.py::TestUndeclaredProviderDimension`. |
| req-anchore-dimensions-3 | Values Bounded Once The Grid Can | Backlog | `anchore.area`'s node lists its allowed values once the Dimension node has a `values` field. | The field arrives with the grid's dimension reshape. |

### The Neutral Finding
----
RID: `req-anchore-neutral`

Status: `Implemented`

A page that shows vulnerabilities from every scanner cannot read each scanner's own types. The shared vulnerability page (today in the playground plugin) reads `compliance_core`'s: a component carries a `compliance_finding`, and the finding concerns a `compliance_vulnerability`, whose CVSS score, exploited-list flag and publication date drive its charts. Anchore's own finding type is invisible to it. The maintainer ruled on 2026-11-17 that Anchore writes the neutral finding beside each of its own, that a scanner may create the shared vulnerability record when it is absent, and that Anchore's CVSS score is used where it is available. This is the pattern `github_core` uses for its alerts.

Anchore's own finding stays the record of what Anchore said, with everything it returned. The neutral finding is the same assertion in the shape every scanner shares. Both exist, on purpose, and an edge joins them.

**What is written for each Anchore finding.**

- One `compliance_core__compliance_finding`, keyed `(source, source_key)`: the source is `anchore`, and the source key is a SHA-256 digest of the five values that key Anchore's own finding. A digest and not the values joined, because a scanner key and a target key can each be long and the neutral key column holds 512 characters; `compliance_core` treats the key as opaque. Its status is `open` while Anchore's finding is current and `withdrawn` once a successful read no longer returns it, with the same reason and time (`req-anchore-states-6`). Its name says the vulnerability and the component, its summary the severity and fix, and `first_detected_at` is Anchore's detection time where it gave one.
- `DETAILS_COMPLIANCE_FINDING__anchore` from Anchore's finding to the neutral one.
- `CARRIES_COMPLIANCE_FINDING__compliance_core` to the neutral finding from the component that carries it: the package the finding's purl names, where the image's parsed inventory holds it, and otherwise the image host. A finding has one carrier, chosen when its neutral finding is first written: the edge is sent only for a finding nothing carries yet. Until `compliance_core` v0.8.13 that edge declared no identity, so sent twice it was two edges, and this same check was also the workaround for that (`compliance-core-tap#91`, fixed in v0.8.13). The check stays for the one-carrier rule; it no longer stands in for anything. If the image's inventory could not be read on that run the image carries it, and it stays there when the inventory arrives later: this plugin sends no edge removals, and a second carrier would count the finding under two components. Collecting again onto an empty grid moves it.
- `CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core` from the neutral finding to the vulnerability record, carrying the fix as that edge defines it: `fixed_versions` (Anchore's fix, split on commas; empty where it named none) and `fix_state` (`wont-fix` where Anchore says the fix is declined, `fixed` where it names one, `not-fixed` where it says there is none, and absent where its record carried no fix field).

The neutral finding is `compliance_core`'s node and carries `compliance_core`'s dimensions. It carries no Anchore dimension.

**The vulnerability record.** For each identifier a finding names, the record is created when the grid holds none, with the identifier and nothing invented. Where Anchore returned NVD's CVSS base score with the finding, that score is written when the record is created, and onto a record the grid holds with no score: version 3 before version 2 wherever it is found (so a secondary entry's version 3 score is used before a primary entry's version 2), within a version the primary NVD entry before a secondary, and a negative number, which Anchore writes where it has none, is not a score. The source is recorded as NVD's own, "as returned by Anchore". A record met without a score takes the first score any later finding of the same run carries, whichever image or scanner it comes from, so the order of reading does not decide it. A record that already has a score is not touched; another source scored it. Nothing else on a found record is ever changed: a fill sends the identifier, the score, and the record's own dimensions exactly as the grid holds them, so they stay as its producer set them. The read-then-write this needs is the same gap as elsewhere (`WORKAROUND(unified-systems-com/tap#1172)`).

Two limits. Anchore names some vulnerabilities by a vendor's identifier (an advisory id) and not a CVE; the record is created under the identifier Anchore gave, so the same flaw may also exist under its CVE id from another source, and nothing here reconciles them. And an identifier longer than the record's 128 characters gets no record, so that finding has no edge to one.

**What is not written yet.** `compliance_core`'s scanner and scan-run types, and the edges from them to a finding. The shared page does not read them, and a finding's provenance is reachable through `DETAILS_COMPLIANCE_FINDING` to Anchore's own finding, its scan run and its scanner.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-neutral-1 | One Neutral Finding Per Anchore Finding | Implemented | Each Anchore finding has exactly one `compliance_finding` with source `anchore`, joined by `DETAILS_COMPLIANCE_FINDING__anchore`; a second run writes no second finding or edge; a finding withdrawn sets its neutral finding to `withdrawn`. The neutral finding carries no `anchore.*` dimension. | `tests/test_collector_neutral.py::TestWritten`. |
| req-anchore-neutral-2 | Carried By The Package Or The Image | Implemented | The neutral finding is carried by the package its purl names where the image's parsed inventory holds it, otherwise by the image host, and concerns the vulnerability record with the fix on that edge. | `::TestWritten`, `::TestPure`. |
| req-anchore-neutral-3 | An Absent Vulnerability Record Is Created | Implemented | A vulnerability record the grid does not hold is created with the finding's exact identifier; an identifier over 128 characters gets none. | `::TestVulnerabilityRecord`, `tests/test_collector_links.py::TestSharedVulnerability`. |
| req-anchore-neutral-4 | Anchore's Score Fills, Never Replaces | Implemented | Anchore's NVD CVSS base score is written to a record it creates and to a held record with no score, leaving that record's other fields as they were; a record with a score is not written at all. | `::TestVulnerabilityRecord`. |
| req-anchore-neutral-6 | A Finding Stored Before This Shape | Implemented | A finding the grid held before neutral findings were written, and that is withdrawn on its first run after, gets its neutral finding withdrawn together with its vulnerability record, its vulnerability edge and a carrier. A finding that already has a carrier gains no second one. | `tests/test_collector_neutral.py::TestStoredBeforeTheNeutralShape`. |
| req-anchore-neutral-7 | The Carrier Follows The Inventory | Backlog | A finding first carried by its image moves to its package when the inventory is later read. | Needs edge removal, which this collector does not send. Until then one carrier, never two: `::TestStoredBeforeTheNeutralShape::test_a_finding_the_image_carries_gains_no_second_carrier_when_the_inventory_arrives`. |
| req-anchore-neutral-8 | Found On The Image | Implemented | Each neutral finding for an image with an OCI digest has one `FOUND_ON_COMPLIANCE_TARGET__compliance_core` edge to the image's host (`computing_core__host`, host type `oci-digest`), with no properties, whatever carries it (package or image); a second run adds no second edge. A finding on a target with no OCI digest gets none, so the VDR keeps fanning it out to every host installing the package. | Owner ruling Q7a, 2026-12-10 (stackarmor_vdr, SAV-1): compliance_core declares the found-on edge and each scanner writes it, so the VDR keeps only the hosts a finding was found on. `FOUND_ON_IMAGE__anchore` stays beside it. `tests/test_collector_neutral.py` |
| req-anchore-neutral-5 | Scanner And Run In The Neutral Shape | Backlog | The Anchore scanner and its runs are also written as `compliance_core`'s scanner and scan-run types with their edges to findings. | Not read by the shared page today. |

### The Standard Pages
----
RID: `req-anchore-pages`

Status: `Implemented`

A stack with this plugin and no other page plugin had nowhere to see what was collected. The maintainer approved a list of standard pages on 2026-11-17 and asked for them to be built on 2026-11-18. They read this plugin's own nodes and the `computing_core` nodes it writes, so they work on a stack that has only this plugin's dependencies. The vulnerability page shared across scanners is a different page, in the playground plugin, fed by `req-anchore-neutral`; these do not replace it.

`grift/pages.grift.json`, registered as the `pages` bundle. One batch: 5 pages, 35 panels, 23 searches. Every panel is a tap_web standard type (`table_panel`, `stat_card_panel`, `text_panel`, `html`); every search is Gryphon. The plugin adds no Python, template, stylesheet or script for them.

| Page | Slug | Kind | Job |
| --- | --- | --- | --- |
| Anchore Vulnerabilities | `/anchore` | board | Someone deciding what to patch sees what Anchore currently reports, by vulnerability and package, then by image, and opens an image. |
| Anchore Images | `/anchore/images` | board | Someone checking coverage sees every image Anchore holds, whether it finished analyzing it, and which carry open findings. |
| Anchore Image | `/anchore/image?digest=` | profile | Someone who picked an image sees Anchore's record of it, every finding on it, current and withdrawn, and its tags. |
| Anchore Image SBOM | `/anchore/image/sbom?digest=` | profile | Someone asking what is in an image sees the packages with open findings, every package, and the SBOM documents they came from. |
| Anchore Collection Health | `/anchore/health` | board | Someone asking whether to trust the other four sees every run, its self-test, how much it read and could not, and the instances collected from. |

#### Design

- **Summary tiles.** Vulnerabilities: open findings, Critical or High, known exploited, with a fix, no longer reported (withdrawn, and resolved on rows earlier versions wrote; not a fix). Images: images, analyzed, not analyzed. Health: runs, self-test not passed. The two profile pages have no tiles on purpose: a count of 0 for an image Anchore has not analyzed would read as clean.
- **Three states.** Analysis state is a badge on every image row, and each findings section says that an image not analyzed has no rows because nothing was read. "Fixed In" shows Anchore's `None` as returned (Anchore says there is no fix) and blank where its record carried no fix field. A digest Anchore holds no record for renders the identity table's empty text with a pointer back, and empty tables below it.
- **Counts and unobserved values.** Gryphon's `!=` is true of a null. So "With A Fix" rules out a finding whose record carried no fix field, and "Not Analyzed" and "Self-Test Not Passed" name the null case in the query, so that a missing state is counted as not done and never as done.
- **Meaning line.** Each table sits under a text panel that says what a row is and what absence means.
- **Links.** An image name opens the image page by digest; the image page links to its SBOM; a run links to its full record in the object viewer. An `html` panel at the top of every page links the three boards.
- **Loud element.** None beyond the red tiles.
- **Icons.** None: the standard table's `entityType` formatter draws an icon for an entity-type column, and these tables have no such column.

#### What these pages do not do

- **No reasons on the health page.** A run's scopes not read are a list of objects on the run. The standard table shows such a field as 60 characters of JSON, so the page shows the count and links to the run's record. Putting the reasons in a table needs them as rows, which is a missing table capability or a missing node (`unified-systems-com/tap#1239`).
- **No sort from the search on traversal tables.** Gryphon refuses `ORDER BY` on a traversal pattern, so those tables arrive unsorted and the reader sorts by a column.
- **No image row with its finding count beside its analysis state.** That needs an optional match from a traversal, which Gryphon v0 refuses. The images page has two tables instead.
- **One instance assumed in the per-image searches.** They select by digest, not by scanner, so one digest held by two Anchore instances shows both instances' rows together.
- **No runtime, policy or VEX tables yet.** The data is on the grid; the pages for it are not written.
- **No fix-centred view.** Ranking fixes by owner is a separate target.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-pages-1 | Five Pages | Implemented | The bundle defines exactly the five pages above at those slugs; the two that need a digest are not discoverable. | `tests/test_pages.py::TestBundle`. |
| req-anchore-pages-2 | Standard Panels Only | Implemented | Every panel is a tap_web standard type; each table and tile reads exactly one search and shows only fields that search returns; every search is read by a panel. | `::TestBundle`. |
| req-anchore-pages-3 | Own Vocabulary | Implemented | Every search names only `anchore__` and `computing_core__` types. | `::TestBundle`. |
| req-anchore-pages-4 | The Searches Run | Implemented | Imported through the real importer over a grid the collector filled, every search executes; current and no longer reported findings are counted apart; an unknown digest is no rows, not an error. | `::TestSearchesOnACollectedGrid`. |
| req-anchore-pages-5 | Rendered | Implemented | Each page renders in a browser with its rows and no console error. | Checked by hand on 2026-11-18 in headless Chromium against a dev stack on tap main loaded with invented data through the collector; not an automated test, and not checked against a real Anchore. |

### Event Time
----
RID: `req-anchore-event-time`

Status: `Implemented`

Core carries one event time for every row: when the thing happened or held in the world, as its source states it, apart from when it was collected and when the grid wrote it (`req-grid-entity-event-time` in tap's `spec-grid-entity.md`, from tap 0.4.6). Core derives it from a field the model names. The plugin sets nothing itself and adds no column; it only says which of the fields it already has is that time. The maintainer asked for these declarations on 2026-11-22.

| Model | Declaration | Field | Kind | Why this field |
| --- | --- | --- | --- | --- |
| `anchore_finding` | moment | `detected_at` | `first_seen` | When Anchore says it first detected the match. Core's rule is that a finding is declared at its start, not at its last change. `fix_observed_at` is a time about the fix and stays a typed field. |
| `anchore_image` | interval, no end | `created_at` | `first_seen` | When Anchore made its record of the image, which is when this scanner first held it. It is not when the image was built, so the kind is not `created`. Anchore states no end. |
| `anchore_runtime_image` | interval, no end | `created_at` | `first_seen` | When Anchore's inventory first recorded the image in that context. `last_seen` is Anchore's last sighting and not a statement that the image stopped running, so it is not the end: core closes an interval only on an end the source states. |
| `anchore_policy_evaluation` | moment | `evaluation_time` | `occurred` | When Anchore evaluated the image. |
| `anchore_vex_annotation` | interval, no end | `annotation_created_at` | `created` | When Anchore says the annotation was created. A withdrawn annotation is a state, and Anchore gives no time for it. `annotation_updated_at` is Anchore editing its record. |
| `anchore_scan_run` | interval | `started_at` to `finished_at` | `occurred` | The run is itself an event with a start and a finish. These are the run's own times, taken from the collector's clock, and are not offered as the collection time of any other object. |
| `anchore_scanner` | none, stated | | | Anchore gives no time at which a deployment came to exist. |
| `anchore_malware_finding` | none, stated | | | Anchore's malware result carries no time for a match. |

Every one of these fields is either a date-time column the collector fills from a parsed, zoned time, or, for `detected_at`, Anchore's text as returned. Where Anchore's text carries no zone or does not parse, core leaves the event time empty and warns; the typed field keeps what Anchore sent, and the collector does not repair it (`req-anchore-record`).

No edge type of this plugin declares an event time. None of them carries a time among its properties, and for an edge type none is core's default.

The declarations need tap 0.4.6. The minimum tap is 0.4.9 from the spine-copies migration (2026-11-24), where core renamed the grid-derived dimension that carries the kind from `time` to `tap.time`. From tap 0.5.0 (2026-11-25) the minimum is 0.5.0. Core's history rows carry each version's event time (`req-grid-history-event-time`), and boot refuses a plugin whose history tables lack `event_start`, `event_end` or `event_precision`, so migration 0009 adds them to the seven history tables.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-anchore-event-time-1 | Every Model Decides | Implemented | Every model the plugin registers either declares an event time or states that it has none; none is left undeclared. | `tests/test_event_time.py::TestDeclarations`. |
| req-anchore-event-time-2 | The Declared Field Is Copied | Implemented | A collected finding, image, runtime image, policy evaluation, VEX annotation and run each carry `event_start` equal to the declared field and the declared kind as the `tap.time` dimension; an image's and an annotation's `event_end` is empty and a finished run's is its finish. | `::TestOnACollectedGrid`. |
| req-anchore-event-time-3 | Scanner Has None | Implemented | A scanner row has no event time and no `tap.time` value. | `::TestOnACollectedGrid`. |
| req-anchore-event-time-4 | No Edge Declares One | Implemented | No edge definition in the plugin carries an `event_time` entry. | `::TestDeclarations`. |

### Field Check
----
RID: `req-anchore-field-check`

Status: `Implemented`

A field report against v0.3.4 (ANCHORE-1 to -5, 2026-12-13) found where the Anchore data stops short of finding → package → owner → reachability. Telling the possible causes apart needs counts and shapes from the operator's own grid, and the operator's rule is that no value from the instance leaves it. The maintainer asked for a command the operator runs in the field, as tenable-tap's instance-metadata check does (2026-12-13).

`manage.py anchore_field_check --as <username>` reads, as that user, what the collector wrote and the edges around it, and prints Markdown fit to paste into an issue: per scanner, numbered and never named, the scheme the instance is read over, the run settings that decide what is written (booleans, and selectors as a count), the latest run's not-read entries grouped by scope words and reason shape, how each current image finding's purl compares with the packages its image installs and whether its package edge was written, the purl shapes on both sides, and the fix fields as returned; then, grid-wide, the SBOM documents by format and holder, the carriers and fix states of Anchore's neutral findings, the runs-image edges by writer and landing place, and the edge and node counts the chain needs.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-anchore-field-check-1 | Reads As A Named User | Implemented | The command requires `--as`; an unknown user is refused, and a user without `grid.read` is refused before anything is read. | `tests/test_field_check.py::TestAuthority`. |
| req-anchore-field-check-2 | No Value Printed | Implemented | Nothing an instance chose is printed unless it is on a fixed list (purl types, distribution namespaces, qualifier keys, reason words, scope words (fixed labels, every shipped source id and every SBOM format; ANCHORE-6), carrier entity types, runs-image writer plugins), and then in the list's own spelling: no casing or punctuation of stored text survives; everything else is a placeholder. Scanners are numbered. That is the guarantee. As a backstop, the finished report is checked against the whole identifying values it read (scanner keys, instance names, addresses, accounts, image digests, whole purls, fix values, selectors) and refused, printing nothing, if any appears; the backstop does not take values apart. | `::TestNoValue`. |
| req-anchore-field-check-3 | The Package Join Is Diagnosed | Implemented | Each current image finding with a purl is counted by its closest match among the packages its image host installs (exact, qualifier order, without qualifiers, same key with another namespace, another type, another version, no match, no inventory, no image host link), with how many of each have the finding-to-package edge. | `::TestReport`. |
| req-anchore-field-check-4 | Reads Only | Implemented | The command writes nothing: the grid's row counts are the same before and after it. | `::TestReport`. |

### v0 Non-Goals
----
RID: `req-anchore-nongoals`

Status: `Proposed`

What this plugin deliberately does not do, and who owns it instead.

#### Implementation

| Not done | Why | Owner or status |
| --- | --- | --- |
| Any write to Anchore: annotations, export jobs, asset-adding jobs, policy authoring, inventory POST or DELETE | Read-only; the credential can be a read-only role | Not built |
| Secret-search, retrieved-file and file-content results; account and API-key endpoints; operator configuration endpoints | Secret-bearing, credential or admin surfaces. Only the fact that a secret was found, its type and its path may be recorded | Excluded |
| The per-file listing of every image | Large, low value in v0 | Backlog |
| Mapping Anchore status to VDR factors | Policy, not collection | `fedramp_20x_vdr`, `stackarmor_vdr` |
| Pages and panels | No data to look at yet | A later spec |
| Enrichment of our own, such as KEV and EPSS lookups | Another plugin's job. Anchore's own KEV flag and EPSS values are stored as it returns them | `vuln_mosaic` |
| A fix model, a severity scale or a house mapping across scanners | Anchore's data is stored as returned; how an organisation reads several scanners together is shaped once the data is on the grid | A later layer; `compliance_core` changes are paused |
| Writing to `compliance_core` | Anchore's data is not mixed into the shared substrate | Not built |
| The GraphQL reports API | It can lag REST | Revisit if REST gaps appear |
| Individual policy findings as nodes | They duplicate the vulnerability findings they reference | Backlog |
| A node per host type explaining each one | Undecided; a first cut is a table in `computing_core` | `computing_core` Not Yet Built |

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-anchore-nongoals-1 | No Write Path | Proposed | No code path sends a non-GET request. | Same test as `req-anchore-client-1`. |
| req-anchore-nongoals-2 | Excluded Endpoints Absent | Proposed | No excluded endpoint appears in the contract extract or the client. | |

## Model catalog

A design-time catalog, superseded by the manifest once the plugin ships.

| Model | Entity type | Category | Rationale |
| --- | --- | --- | --- |
| Scanner | `anchore__anchore_scanner` | Anchore-specific | One Anchore instance and account. |
| Scan Run | `anchore__anchore_scan_run` | Anchore-specific | One collection, with the probe, the self-test verdict and the scopes not read. |
| Finding | `anchore__anchore_finding` | Anchore-specific | Anchore's assertion that a package in an image or source is affected, with its fields as returned. |
| Application | `anchore__anchore_application` | Anchore-specific | Anchore's grouping of images and SBOMs; no neutral equivalent. |
| Application Version | `anchore__anchore_app_version` | Anchore-specific | A version with its own status, chain and policy result. |
| Asset | `anchore__anchore_asset` | Anchore-specific | A named, typed thing in a version that references an image or an SBOM. |
| VEX Annotation | `anchore__anchore_vex_annotation` | Anchore-specific | One type for both scopes; a vulnerability status statement. |
| Runtime Image | `anchore__anchore_runtime_image` | Anchore-specific | An image in use in a context, with its last-seen times. |
| Malware Finding | `anchore__anchore_malware_finding` | Anchore-specific | One signature match at one path in one image, as Anchore's malware scan returned it. |

## Edge types

| Edge | From → To | Properties | Rationale |
| --- | --- | --- | --- |
| `HAS_VERSION__anchore` | application → version | none | Containment: a version exists only within its application. |
| `PRECEDES_VERSION__anchore` | version → version | none | Anchore's previous-version chain, drawn forward. |
| `CONTAINS_ASSET__anchore` | version → asset | none | Containment: an asset exists only within its version. |
| `REFERENCES_IMAGE__anchore` | asset → image host | none | Reference to a `computing_core` host. |
| `REFERENCES_SBOM__anchore` | asset → sbom_document | none | Reference to a `computing_core` document. |
| `ANNOTATES_IMAGE__anchore` | VEX annotation → image host | none | Image scope. |
| `ANNOTATES_VERSION__anchore` | VEX annotation → version | none | Application-version scope. |
| `RUN_OF_SCANNER__anchore` | scan run → scanner | none | Which instance and account a run read. |
| `FOUND_ON_IMAGE__anchore` | finding or malware finding → image host | none | The image a finding concerns. |
| `LOCATED_IN_FILE__anchore` | malware finding → file | none | The `computing_core` file at the path the match names, in the image scanned. One file per finding. |
| `FOUND_IN_PACKAGE__anchore` | finding → package | none | The package a finding concerns. |
| `FOUND_IN_SBOM__anchore` | finding → sbom_document | none | The SBOM a source finding concerns. |
| `ABOUT_VULNERABILITY__anchore` | VEX annotation or finding → vulnerability | none | Links to the shared vulnerability record with exactly that identifier. A finding's record is created when absent (`req-anchore-neutral`); an annotation creates none. |
| `ABOUT_PACKAGE__anchore` | VEX annotation → package | none | Links to the neutral package when scoped. |
| `OBSERVES_IMAGE__anchore` | runtime image → image host | none | Joins an image in use to the image host. |
