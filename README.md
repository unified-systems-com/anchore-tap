# anchore-tap

TAP plugin that reads vulnerability findings, SBOMs, VEX statements, policy results and runtime inventory
from Anchore Enterprise, hosted or on-prem, and holds them on the grid as Anchore returns them, to support
FedRAMP vulnerability detection and response (VDR).

**Status: v0.1.5, with SBOM package inventory on main, spec-derived and not yet run against a real Anchore.** The observation command, the
read-only client, the nodes and edges, the per-run self-test and probe, and a collector (`anchore:anchore`)
exist and are tested against a canned instance. Every field is taken from Anchore's published OpenAPI file
(2.20.0), not from a recorded response, so expect the first real run to find differences. The spec says no
requirement reaches `Implemented` before a recorded response replaces its assumptions.

## What it owns, and will own

- A read-only collector for Anchore's REST API (`/v2`), using `requests`.
- Built so far: the scanner, scan run and finding nodes, the image documents and the links described below. Still to build: VEX annotations, applications, versions, assets and runtime observations.
- Anchore-owned nodes (scanner, scan run, finding, VEX annotation, application, version, asset and
  runtime observations) holding Anchore's fields unchanged, linked to the `computing_core` image host,
  package and SBOM nodes they concern, and to the shared vulnerability node when it exists.

## What lives elsewhere

- Mapping Anchore status onto VDR factors: `fedramp_20x_vdr` and `stackarmor_vdr`.
- Reading Anchore beside other scanners (a shared fix model, severity scales, house mappings): a later
  layer, shaped once Anchore's data is on the grid. This plugin writes nothing to `compliance_core`.
- Pages and panels: a later spec, once there is data to look at.

## Testing on a field host

`docs/remote-testing.md` is the procedure for a host with a real Anchore instance: it confirms the account
header question (A10), what image metadata holds (A7) and the run-configuration move with one real collection
(A6). It is written so it can be handed to an agent on that host, which runs it and sends back the lines it names.

After a run, `manage.py anchore_field_check --as <username>` (a user holding `grid.read`) prints a Markdown report of
what the pull left on the grid: counts and fixed-vocabulary shapes only, with every name, digest, version, address and
selector withheld, so it can be pasted into an issue. If the report would print a value it read, it prints nothing
and names only the kind of value it caught.

## Upgrading to several requests at once (run configuration version 6)

A run now reads its images several at a time. The new setting `limits.max_concurrent_requests` says how many requests
to Anchore are open at once, and it is optional: left out, it is 4.

- **Every existing run configuration changes behaviour without being edited.** After the upgrade it reads 4 images at
  a time where it read one: 4 connections to Anchore, and the responses of up to 4 whole images in memory at once,
  where it held one image's. An image is several responses (vulnerabilities, ancestors, one policy evaluation per
  tag, three SBOMs, VEX annotations, malware) and `limits.max_response_mib` caps each one, so the most a run can hold
  is 4 times everything one image returns, which for large SBOMs is well above 4 × `limits.max_response_mib`. Set
  `limits.max_concurrent_requests` to 1 to keep reading one at a time.
- Nothing else is needed. A version 5 run configuration is carried to version 6 as it is; it is not refused and does
  not need saving again.
- What a run writes and reports is the same at any number: images are still written one at a time, in the order
  Anchore lists them.
- The plugin sets no upper bound and does not pace requests. If Anchore answers requests with 429, the run says how
  many in a `REQUESTS_THROTTLED` warning; each is retried as before, and an image whose read is still refused is
  listed as not read with its findings left as they were. Lower the number if that warning repeats.
- With a run time limit, the images already being read when the limit passes are finished and written; at 4, that
  is up to 4 images where it was one.

## Upgrading to malware scan results and the core run id (tap 0.10.0)

This release is a breaking change for the scan run, and it adds one read per image.

**The scan run's key changed.** `anchore_scan_run` was keyed by the scanner and a `run_id` the collector made up. It is now
keyed by the scanner and `tap_run_id`, core's id of the collection job that wrote it, which core fills in. The `run_id`
field is gone. `last_seen_run_id` on findings, policy evaluations and VEX annotations holds the same job id as text (36
characters, with dashes), so a finding's last run is the scan run whose `tap_run_id` is that value, and core's run
inspection lists the scan run under its job. Anything of yours that reads `run_id` on a scan run, or compares
`last_seen_run_id` to it, needs `tap_run_id`. Nothing is migrated: tap 0.10 starts on a fresh grid.

**Malware scan results are read.** For every image a run reads it now also reads
`GET /images/{image_digest}/content/malware`. There is no setting for it.

- Anchore's record of the image says whether a malware scan ran: `malware_scan_status` is `ran`, `not_enabled` or
  `unknown`. Only `ran` means the image was scanned. `not_enabled` and `unknown` do not mean clean.
- Each match is an `anchore_malware_finding` with the path and the signature as Anchore returned them, a neutral
  `compliance_core` finding beside it, and a `computing_core` file node for the path, held by the image.
- A match is withdrawn (`not_returned`) when a later scan that ran, by the same scanner, no longer reports it, and when
  its image stops running or leaves Anchore, under the same switches as vulnerability findings (next section). A read
  that failed, or that does not say the scan ran, ends nothing.
- A malware read that fails ends the run `partial` with `MALWARE_NOT_READ`, and the image is listed as not read on the
  scan run. The response shape is taken from Anchore's API description and has not yet been seen on a live instance.

Anchore runs its malware scanner only when it analyzes images itself (centralized analysis) and the scanner is turned on
there; that is Anchore's configuration, not this plugin's.

This release needs tap 0.10.0 or later, computing_core 0.18.0 or later, and, where aws_core is installed, aws_core
0.12.1 or later.

## Upgrading to withdrawal of images that stopped running or left Anchore (tap 0.10)

Until this release a finding stayed `current` until a later read of its own image dropped it. The findings of an image that
was scaled to zero, or deleted from Anchore, therefore stayed `current` for ever. A run can now withdraw them, in two cases:

- `not_running`: the configuration reads running images only (`scope.running_only` true) and the image, still in Anchore
  and in the configuration's repositories, is no longer in the running selection. Nothing is probed.
- `target_not_returned`: the image is no longer in Anchore's image list, and one read of it answers 404. Each such read
  spends one unit of the run configuration's `reconcile_budget`.

Neither happens unless you turn it on. Both need the run's reconcile authority, which tap 0.10 puts on the run
configuration: `reconcile_authority` true on the configuration, and the collector armed (`manage.py arm_reconcile`). With
either off, a run withdraws nothing for these reasons and its report says so (`WITHDRAWALS_HELD`). With `reconcile_budget`
0, images that left Anchore are never probed, so `target_not_returned` withdraws nothing; set the budget to at least the
number of images you expect to leave Anchore between two runs.

A run withdraws nothing as `not_running` when its inventory read failed or selected no running image at all, which it
treats as unknown, and nothing for either reason when it reached its time limit or was reached at a new address. Every run
reports what it did in one `WITHDRAWALS` line.

One thing to know before turning it on for two configurations of the same Anchore account: findings belong to the scanner,
not to the configuration. If a running-only configuration and a whole-estate configuration cover the same repositories, the
first withdraws the findings of an image that is not running and the second makes them current again, every time. Give the
two configurations repositories that do not overlap, or leave `reconcile_authority` off on one of them.

This release needs tap 0.10 or later.

## Upgrading to withdrawn findings (compliance_core 0.9.7)

Up to 0.5.3 a finding that a successful read of its image no longer returned was marked `resolved`, and so was its
neutral `compliance_finding`. Anchore reports no fix in that case: an image digest does not change, so the finding left
the read because Anchore's vulnerability data changed. Every consumer that reports dispositions counted those findings
as remediated (anchore-tap#131). They are now `withdrawn`, with `withdrawal_reason` `not_returned` and `withdrawn_at` the
start of the run that saw them gone, and a finding Anchore reports again goes back to `current` (`open`). The run
report's `resolved` count is now `withdrawn`, and the Vulnerabilities page's card reads "No longer reported".

This release needs compliance_core 0.9.7 or later, the first with `withdrawal_reason` and `withdrawn_at`; upgrade it
first. Findings an earlier version stored as `resolved` are left as they are; a reload clears them if the owner wants.

## Upgrading to the required vendor filter (run configuration version 5)

Up to 0.5.2 the collector never told Anchore whether to include the vulnerabilities the distribution vendor will not
fix, so Anchore applied its own default and left them out: every finding carried `will_not_fix` false, and old base-image
CVEs (mostly Debian) were missing (anchore-tap#128). The choice is now a required setting, `vulnerabilities.vendor_only`,
with no default. After upgrading, a configuration that does not state it refuses to run and names the setting.

To see everything, edit the Anchore run configuration (Administrivia, CARES, the configuration's edit page) and set
`vulnerabilities.vendor_only` to **false**, then run once. The won't-fix findings land with `will_not_fix` true, so they
can still be told apart from the rest, and the run report's `VULNERABILITY_FILTER` line counts them. Set it to true only
to keep the old behaviour. A configuration seeded from a boot profile is rewritten by the next boot, so set it in the
profile instead.

## Upgrading to the 32 MiB SBOM size cap

This release needs computing_core 0.16.2, whose CycloneDX parser accepts documents up to 32 MiB (8 MiB before). Large
syft documents (11 to 15 MB in the field) were refused at 8 MiB and counted under `SBOMS_NOT_PARSED` as over the size
cap. Install this release, which pulls computing_core 0.16.2 or later. Nothing is reloaded: the next run that fetches
those documents again parses them. Check that `limits.max_response_mib` is at least the size of your largest SBOM, since
a body over that limit is never read.

## Upgrading to the core image-index edge

The link from an image index (the digest a runtime reports) to the platform image Anchore analyzed is now computing_core's
`INDEXES_PLATFORM_IMAGE__computing_core` (computing_core 0.16.1), so every reader can follow it; the plugin's own
`INDEXES_PLATFORM_IMAGE__anchore` is removed. Install this release and computing_core 0.16.1 or later, then reload the
grid: rows of the removed edge type are not migrated.

## Upgrading to the distro package key and plain-http SBOMs

This release needs computing_core 0.16.0, whose package key carries the distribution, and it adds the required run
setting `sbom.plaintext_sources`. For an instance read over plain `http` whose SBOMs should be parsed, do these steps,
in this order:

1. Upgrade: install this release of anchore-tap and computing_core 0.16.0 or later.
2. Reload the grid. Packages and source packages written before computing_core 0.16.0 have no distribution and are
   refused on their next write, so the grid is reloaded rather than migrated.
3. In the Anchore run configuration, set `sbom.plaintext_sources: true` and save it. A configuration saved before this
   release is refused until it states this setting; one read over TLS can state `false`, which changes nothing there.
4. On the server, set `TAP_COMPUTING_CORE_SBOM_PLAINTEXT_SOURCES=allow` in the environment of the TAP processes and
   restart them, since the environment is read at startup. Unset, it is `refuse`: the run warns
   `SBOM_PLAINTEXT_SETTING_INEFFECTIVE` before it reads anything, and `SBOMS_PLAINTEXT_REFUSED` after.

With both set, the next run parses the SBOMs, records each one's transport as `plaintext`, warns
`SBOMS_PARSED_OVER_PLAINTEXT`, and joins findings to the packages they list; `PACKAGE_JOINS` in the run report says how
each finding met its package. `SBOMS_NOT_PARSED` counts every SBOM the run recorded and did not parse, by reason: SPDX
and Anchore-native documents are recorded only, and a CycloneDX document over the parser's size cap is not parsed.

## Upgrading to tap 0.7

The floor is tap 0.10.0: a type declares what ends it and the scan run carries core's run id (see the first section above), on top of rc.1, where the collector declares to core what a run resolves by absence and every edge type declares at most one live edge per source. The CI record carries the boot-record `identity` block (tap#1759), and the plugin pins computing_core 0.18.0, for the keyed file, and compliance_core 0.10.0, the first release of it that runs on tap 0.10. The envelope's `instance_name` and `base_url` are declared to core as the instance's name and address, so core refuses a run when two envelopes naming one instance disagree on the address. A run that reaches the instance at a different address from the last run writes what it reads but resolves nothing by absence, and ends partial with reason `identity_drift`; the next run at the new address resolves as usual.

## Upgrading to tap 0.6

The instance is named, not addressed (anchore-tap#106), and the name lives in the envelope (v0.3.3): every
`anchore_api_credential` envelope now needs `instance_name`, the operator's name for the Anchore instance it
reaches, beside `base_url` and the credential. Every configuration that uses the envelope shares it. The scanner's
key, and every key under it, is that name and the configuration's account; the address is no longer part of it,
so reaching the instance through another proxy, port or scheme stays one scanner. The run-configuration schema
is version 3 and does not admit `instance_name`. A v0.3.2 configuration that holds it is refused until the
operator moves the name to the envelope and removes it from the settings. A version 1 configuration needs no
change. The name, address, scheme and CA path are now readable in run reports; only the credential is masked.
Anchore data collected before v0.3.2 is keyed by the address, so reload it rather than collecting over it.

Writes per image: a run now writes each image as soon as it is read, one GRIFT write per image, and ends
with a write of the running inventory (when there is one), then one of the scanner and the run record. Nothing changes in the envelope or the
settings. A run's batches are named `Anchore collection: image N of M` and `... running inventory` and `... run record`, and
their `description_json` format is `tap.anchore.collection-v1` (`{"write": ...}`, was `-v0` with
`{"scanners": ...}`). The report's `BATCHES` entry is replaced by `WRITES`. The observation command also reads
each image metadata type except a Dockerfile, printing key names only.

From v0.3.0 the plugin runs on tap 0.6.4 (`requires_tap >=0.6.4`). It reports each run through core's run report
(below, "Running the collector"), so a run's outcome is read from the job's `status`, `conclusion` and `report`
instead of the collector's own diagnostic lists. Nothing changes in the envelope or the settings, and there is
no migration. It also fixes v0.2.0's settings schema, which lacked the `$id` core requires, so core refused to
create any configuration of `anchore:anchore`; upgrade before creating one.

v0.3.0 changes one setting, and that change is breaking: `limits.max_run_minutes` becomes `limits.run_time`, a choice core's
typed form can draw. Rewrite `"max_run_minutes": null` as `"run_time": {"kind": "unlimited"}`, and
`"max_run_minutes": N` as `"run_time": {"kind": "minutes", "minutes": N}`. Settings still holding
`max_run_minutes` are refused. The limit's values and what it does are unchanged.

v0.2.0 moved to tap 0.6.1 and is breaking in three ways:

- **Run configurations.** The envelope now holds only `base_url`, `scheme`, `ca_bundle` and the credential
  fields. `account`, `scope`, `inventory_max_age_hours`, `limits`, `create` and `annotation_excluded_keys` move
  to a run configuration's settings (`schemas/anchore_run_configuration.schema.json`), and every one of them is
  required. An envelope that still carries any of them is refused. To move an existing envelope, take those keys
  out of it and create one configuration of `anchore:anchore` whose `secret_ref` names the envelope
  (`tap_cares.services.create_run_configuration`, which needs `cares.configure`, or a boot profile's
  `configurations` entry). Its settings hold the keys you took out, with the missing ones filled with the values
  the plugin used before (`schemas/examples/anchore.settings.example.json`: 64 MiB, 5000 rows, no time limit, 4 requests at once,
  Kubernetes on, ECS off, 24 hours, no excluded keys). One configuration is one instance and account; two
  accounts on one instance are two configurations naming the same envelope.
- **Migrations reset** to one `0001_baseline` on tap_grid's `0001_baseline`. A grid from v0.1.11 or earlier is
  reloaded, not upgraded.
- **The observation command** takes `--settings <file>` with `--key`, because the account to observe is a
  setting. The open question it answers first, whether a credential authenticates without the
  `x-anchore-account` header, decides whether the account stays a setting.

## Read first

`specs/spec-anchore-v0.md`: identity, philosophy, every requirement with acceptance criteria, the model
catalog and the edge types.

## A first session against an Anchore instance

The observation command reads an instance, records every raw response in `~/anchore-recordings/`
(private, outside any repository) and prints which open questions it answered. It is read-only and
writes nothing to the grid.

1. Copy one of `tap_plugin/anchore/schemas/examples/*.secret.example.json` (basic, API key or bearer) to
   `anchore-<name>.secret.json` under a **private** secrets directory (not the shared `~/tap-secrets`),
   rename its `key` to match the file, and fill in a **read-only** credential. Never commit it, and never paste
   it into chat.
2. From a core checkout with a virtualenv holding `requests`, `jsonschema` and `django`:
   `TAP_SECRETS_ROOT=<private dir> PYTHONPATH=<core checkout>:<this checkout> python -m tap_plugin.anchore.observe --list`
   then `--key <name> --dry-run`, then `--key <name> --settings <settings file>`, where the settings file is a
   copy of `tap_plugin/anchore/schemas/examples/anchore.settings.example.json` with your account filled in.
3. Run it once per credential scheme and per instance. Recordings stay local; commit a fixture only after
   reviewing a trimmed copy.

## Choosing what a run reads

An Anchore account can hold far more images than are deployed, so the run configuration's settings say which
ones a run reads (`req-anchore-scope`). This one has no value before run configurations to fall back on:

    "scope": {"running_only": true}

- `true` reads only the images Anchore's runtime inventory reports as running. With nothing else set, that
  is everything running.
- `false` reads every image on the instance.

Settings without it are refused. Every other setting is required too, except the three selector lists:

| setting | meaning |
| --- | --- |
| `account` | The Anchore account read, part of every key, sent as `x-anchore-account`. Required. |
| `scope.aws_account_ids` | Optional. Running in ECS in these accounts (read from the container's ARN). |
| `scope.context_prefixes` | Optional. Running in an inventory context that begins with one of these; `prod-east/` is one cluster. |
| `scope.repository_prefixes` | Optional. Registry and repository begin with one of these. Narrows what is read in either mode, and what the runtime inventory writes: a running container whose image is outside them is not written. |
| `inventory_max_age_hours` | How recently Anchore must have seen a record for it to count as running. 24 before run configurations. |
| `limits.max_response_mib` | The largest response body read, in MiB, up to 1024; 64 before. A larger body is not read and is listed as not read. Raise it for very large SBOMs. |
| `limits.max_batch_rows` | The most rows one batch of a run holds; 5000 before. A larger run is written as several batches, so one failed write does not lose the whole run. |
| `limits.max_concurrent_requests` | Optional, default 4 (the owner's ruling). How many requests to Anchore a run has open at once while it reads images; 1 is one at a time, as every earlier version read. Any whole number of 1 or more; the plugin sets no upper bound. Images are still written one at a time in list order, so what a run writes and reports does not depend on it. A run opens this many connections and holds the responses of at most this many images in memory at once. An image is several responses (vulnerabilities, ancestors, one policy evaluation per tag, three SBOMs, VEX annotations, malware), each up to `limits.max_response_mib`, and all of an image's responses are kept until its turn, so the most memory held is this many whole images' responses, not this many single responses. Lower it if a run reports `REQUESTS_THROTTLED`. |
| `limits.run_time` | How long a run may keep starting new image reads: `{"kind": "unlimited"}` states no limit, as before, and `{"kind": "minutes", "minutes": N}` sets one, 1 to 10080. Past it, the images left are listed as not read, their findings are left alone, and what was read is written. |
| `create.ecs` | True creates the `aws_core` ECS container, task, service and cluster nodes the grid lacks for the selected containers; false before. Read the spec's "Concerns to recognise in the field" first. |
| `create.kubernetes` | Writes the Kubernetes cluster, namespace, node, pod and container objects behind the running containers in scope, into `computing_core`'s Kubernetes types; true before. |
| `create.packages_from_findings` | Optional, default true (the owner's ruling): where a finding's package is neither in its image's parsed SBOM nor on the grid, create it from the finding with its key fields only and join the finding to it. False joins only to packages that exist. |
| `sbom.plaintext_sources` | Required. True parses a CycloneDX SBOM fetched over plain `http` where the installation also allows it (`TAP_COMPUTING_CORE_SBOM_PLAINTEXT_SOURCES=allow` on the server); false records such a document without parsing it. Over TLS it changes nothing. New in run configuration version 4: a version 3 configuration is refused until it states this. |
| `annotation_excluded_keys` | Annotation keys never stored, beside the ones `computing_core` refuses; an empty list excludes nothing more. |

Where `aws_core` is installed, each selected ECS container is joined to the `aws_core` container with the same ARN by `RUNS_IMAGE` to its image; nothing on that container is written, and one the grid does not have is counted on the scan run.

Account and context settings are a union. An image the scope leaves out is not read, and its findings on
the grid are left as they were: out of scope is not clean. The scan run records the settings it ran with
and how many images were listed, selected and left out.

A runtime reports a multi-platform image by its index digest, while Anchore analyzes one platform's
image under its own digest. A running digest is therefore matched on an image's `parent_digest` as
well as its `image_digest`: the findings are read under the analyzed image, the runtime image node
keeps the running digest and lists the analyzed ones in `analyzed_digests`, and several platform
images under one index are all read.

## Packages from the SBOM

Each image's CycloneDX SBOM is parsed into its package inventory with `computing_core`'s parser
(v0.10.5 or later; v0.10.6 for image facts and tags): package nodes shared across images, joined to the image's host, and each
finding joined to its package by purl. The document is unsigned, so it is recorded as
source-authenticated, never verified. An instance read over plain `http` has its SBOMs recorded and
not parsed.

## Base image or application

Each image's vulnerabilities are read with `base_digest=auto`, so Anchore works out the image's
base image and marks each finding `inherited_from_base`: true when the vulnerable package came
with the base, false when it was added on top. The finding also records `base_digest`, the base
Anchore compared against. An image is joined to the images it was built on by
`BUILT_ON_IMAGE__anchore`.

Anchore can only name a base it has itself analyzed. Where it names none, the flag is empty,
which means unobserved, not "no base". Add your base images to Anchore to fill it.

## Running the collector

A run reads one run configuration: the envelope its `secret_ref` names and its settings. Do the first session
above first and keep the envelope. It checks that `GET /account` names the configured account and confirms that
account with core, which ends a run misconfigured if the configuration's previous run reached another; then it runs
the self-test against the instance's own API description, lists the images, and for each analyzed image reads
the vulnerabilities and the three SBOM formats, and writes each image as soon as it has read it; then the
running inventory, then the scanner and the run record (`req-anchore-limits-9`).

What lands on the grid: an Anchore scanner, one scan run per collection (probe results, self-test verdict, and
every scope read or *not read* with the reason) and one finding per vulnerability assertion, all holding
Anchore's values as returned; an image host (`oci-digest`) only where none exists; one `sbom_document` per
format, keyed by the digest of its exact bytes, never marked verified, with nothing parsed into packages; and
edges from findings to the image host and, only where it already exists with exactly the same identifier, to the
shared vulnerability. A scope that was not read is never a clean result, and a read that failed leaves the
findings it would have updated as they were.

To try it, boot a profile that installs the plugins the `ci` record in `tap_plugin/anchore/boot/ci.boot.json`
lists, create a configuration (above), and fire the collector with it as the scheduler actor:

    with acting_as(get_builtin_actor(SCHEDULER)):
        job = run_collection(collector, run_configuration=configuration, caller_context=CallerContext(), manual_run=True, manual_run_source="dev-test")

then read the job's `status`, `conclusion` and `report`. The report has one scope, `account:<account>`.
`complete` means every read the run attempted returned. `partial` means some reads did not (an image, an SBOM,
the inventory, a Kubernetes or ECS list, a policy evaluation, a VEX or ancestor list, or the run-time limit), and
the scope's reason and message name which; core then marks the run's lifecycle batch failed, while what was read
stays written. `failed` means the scanner was skipped, or core refused the account: stopped before its first write, nothing was
written; stopped partway, the images written before the stop stay, and the report says how many (`RUN_STOPPED`).
A write the grid refuses loses only its own image (`WRITE_REFUSED`, scope `partial`). A write over
`limits.max_batch_rows` that is refused partway is reported as `WRITE_PARTLY_LANDED`, naming what landed; nothing
it would have withdrawn is withdrawn unless everything it read landed. With no envelope
loaded, the run fails before declaring a scope (`error`, scopes `undeclared`), which is the intended refusal.

## Standing it up

The plugin's own tests run in the stack described by `tap_plugin/anchore/boot/ci.boot.json`:
`spawn-session.sh <label> --from 'git+https://github.com/unified-systems-com/anchore-tap@<rev>#ci' --dev-plugins anchore`,
then `pytest --pyargs tap_plugin.anchore.tests`. The record pins `computing_core`, `compliance_core` and
`aws_core` at their tap 0.10 releases, and this plugin at its own release.
