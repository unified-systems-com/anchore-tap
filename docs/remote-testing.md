# Remote testing: confirming A6, A7 and A10 on a field host

This file is written for an agent, or a person, working on a testing host that has a real Anchore instance
and a TAP install. It covers three checks the anchore-tap maintainers cannot run themselves, because the
credential and the instance live only on that host:

| Check | What it confirms | Time |
| --- | --- | --- |
| A10 | Whether an Anchore credential logs in without the `x-anchore-account` header | 2 minutes |
| A7 | What each image metadata type holds (key names only), and whether any names the image's source repository | 2 minutes, same command as A10 |
| A6 | That the envelope moved to the run-configuration shape, and that one real collection runs | 15 to 30 minutes |

Each check ends with exactly what to send back. Send that and nothing else.

## Rules for whoever runs this

Read these before running anything. They are not optional.

1. **The agent only reads.** Every request to the Anchore instance is a GET through the plugin's read-only
   client; do not call any Anchore endpoint by hand, and do not use any other tool against the instance.
   Nothing the agent runs here writes to TAP. The two steps that do (A6 steps 2 and 3: creating a run
   configuration and starting a run) are the operator's, done in the web UI; the agent only prepares their
   inputs and reads the result afterwards.
2. **Never send a secret.** Never paste, print, log or send the credential, the envelope file, or anything
   from the secrets directory. Do not `cat` the envelope. If an output line contains anything that looks
   like a credential, stop and report only that it happened.
3. **Send printed output, never recordings.** The observation command saves every raw response under
   `~/anchore-recordings/` (owner-only, outside any repository). Those files hold real image data. They stay
   on the host. Send only the lines this file asks for.
4. **No account names, image names, digests or tags in feedback.** The command already masks them; if one
   appears anyway, replace it with `<redacted>` and say you did.
5. **Stop on surprise.** If a command fails in a way this file does not describe, stop and send the error
   text (with secrets and names removed) instead of improvising a fix.

## Before you start

You need:

- the TAP install on this host running this anchore-tap release or later (`python -c "import importlib.metadata as m; print(m.version('anchore-tap'))"` from the TAP environment);
- the Anchore envelope already on the host, in a private secrets directory (not a shared one). You need its
  **key** (the file is `<key>.secret.json`), not its contents. From v0.3.3 the envelope must hold
  `instance_name`; if the A6 step 1 check shows it missing, the operator adds it before A10 and A7, since
  the observation command refuses an envelope without it;
- a settings file: copy `tap_plugin/anchore/schemas/examples/anchore.settings.example.json` from the
  installed package to a private path and set `"account"` to the Anchore account to read. Leave every other
  value as the example has it unless the operator says otherwise.

Find the installed package directory with:

    python -c "import tap_plugin.anchore, pathlib; print(pathlib.Path(tap_plugin.anchore.__file__).parent)"

## A10 and A7: one observation run

Run from the TAP environment, with `TAP_SECRETS_ROOT` pointing at the private secrets directory:

    TAP_SECRETS_ROOT=<private dir> python -m tap_plugin.anchore.observe --list
    TAP_SECRETS_ROOT=<private dir> python -m tap_plugin.anchore.observe --key <key> --settings <settings file> --dry-run
    TAP_SECRETS_ROOT=<private dir> python -m tap_plugin.anchore.observe --key <key> --settings <settings file>

`--list` and `--dry-run` send nothing; they confirm the envelope is found and show the plan. The third
command reads the instance. It samples one analyzed image (`--max-images 1` is the default; leave it).

### What to send back for A10

From the section headed `Answers to the open questions:`, the two lines that begin:

    - scheme ...: GET /account with the account header -> ..., without it -> ...
    - /account body keys [...]; a value equals the configured account: ...

and from the request table, the two rows whose request is `GET /account` (status, ms, bytes, content type).

What the maintainers learn: if `without it -> 200`, the account stays a run setting as built. If
`without it -> not 200`, the account has to move back into the envelope, and they will say so.

### What to send back for A7

From the same `Answers` section, every line that begins `metadata`:

    - metadata types listed: [...]
    - metadata <type>: response {...}
    - metadata <type>: decoded 'metadata' {...}
    - metadata <type>: source-repository label keys present: [...]

Before sending them, read every key name in them. Key names come from the instance's metadata, and a
label's name is chosen by whoever built the image: replace any key name that looks like it carries a secret,
a customer name or an internal identifier with `<redacted>`, and say you did. These lines carry key names and nesting only (`"str"`, `"int"`, `"list of N"` in place of every value), never
a value. A Dockerfile type is listed but never fetched; its row in the request table reads `not read` with
`retrieved file content is not read`, which is correct. Also send the request-table rows whose step is
`metadata`.

What the maintainers learn: whether Anchore's image metadata carries the label that names an image's source
repository, and in which type and shape, so the metadata read can be built from what this instance returns.

## A6: the envelope on run configurations, and one real collection

Since v0.3.3 an envelope must hold `instance_name`, the operator's name for this Anchore instance, beside
`base_url`, `scheme`, `ca_bundle` and the credential fields, and may hold nothing else. If it
still holds `account`, `scope`, `inventory_max_age_hours`, `limits`, `create`, `annotation_excluded_keys` or
`annotation_allowlist`, every run is refused.

### Step 1: check the envelope's key names, not its values

Print the top-level key names only:

    python -c "import json,sys; d=json.load(open(sys.argv[1])); print(sorted(d.get('data', d)))" <private dir>/<key>.secret.json

If `instance_name` is missing, the operator adds it: any short name for this instance, the same one every time
it is collected, since changing it later starts a new scanner. If any key other than `instance_name`, `base_url`,
`scheme`, `ca_bundle` and the credential fields appears, the operator must remove it from the envelope (and keep
its value for step 2). Editing the envelope is the operator's job; an agent reports the key names it found and
waits.

Send back: the list of key names printed (names only).

### Step 2: the operator creates one run configuration (in the web UI)

This step changes TAP, so the operator does it, not the agent. In the TAP web UI, the operator opens the
run-configuration form for the `anchore:anchore` component (the form draws every setting) and creates one
configuration:

- secret: the envelope's key from step 1;
- settings: the settings file from "Before you start", with any values moved out of the envelope copied in.
  `limits.run_time` is `{"kind": "unlimited"}` or `{"kind": "minutes", "minutes": N}`, and any
  secret-bearing annotation keys go in `annotation_excluded_keys`.

The agent's part is to give the operator those two inputs and record whether the form accepted them.

Send back: whether the configuration was created, and if the form refused it, the refusal message with any
account name replaced by `<redacted>`.

### Step 3: the operator starts one run; the agent reads its report

Starting a run writes Anchore's data to the grid, so the operator starts it, from the web UI (a manual run
of the configuration created in step 2). When it has finished, the agent reads the job's report. This
reads TAP and writes nothing. In `python manage.py shell` on the TAP host:

    from tap_cares.models import CollectionJob, RunConfiguration
    configuration = RunConfiguration.objects.get(name="<the configuration's name from step 2>")
    job = CollectionJob.objects.filter(run_configuration_id=configuration.entity_id).order_by("-started_at").first()
    print(job.status, job.conclusion, job.started_at, job.finished_at)
    for scope in job.report["scopes"]:
        print(scope["status"], scope.get("reason"), scope.get("message"))
    for level, counted in job.report["counts"]["diagnostics"].items():
        print(level, counted.get("by_code"))
    print(job.report["counts"].get("component"))

Each image is written as soon as it is read, so a long run shows images on the grid before it ends.

Send back:

- `job.status` and `job.conclusion`;
- each scope's status, reason and message (account names replaced by `<redacted>`);
- the diagnostic codes by level with their counts, as printed (codes only, such as `WRITES`,
  `IMAGE_NOT_READ`, `WRITE_REFUSED`, `SELFTEST_DIFFERENCE`, `VEX_ANNOTATIONS`);
- the component counts line as printed (findings, withdrawn, images read and not read, SBOMs, running image
  records, ECS links);
- the run's start and finish times, as printed.

What the maintainers learn: that the run-configuration move works on a real instance, how long a real run
takes, whether any write is refused, and which reads came back partial. This run is also what sizes any
future parallel reading against Anchore (owner ruling Q53b).

## Feedback template

Copy this, fill it in, and send it as plain text:

    anchore-tap remote test, host <host label, not an address>, anchore-tap <version>, tap <version>

    A10
      answer lines: ...
      /account rows: ...

    A7
      metadata lines: ...
      metadata rows: ...

    A6
      envelope key names: ...
      configuration created: yes/no (message: ...)
      job: <status> <conclusion>, <wall-clock time>
      scope: <status> <reason> <message>
      diagnostics: error [...], warn [...], info [...]
      counts: ...

    Anything unexpected: ...
