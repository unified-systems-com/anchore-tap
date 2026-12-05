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

1. **Anchore is only read; TAP is written only where a step says so.** Every request to the Anchore instance
   is a GET through the plugin's read-only client; do not call any Anchore endpoint by hand, and do not use
   any other tool against the instance. A10, A7 and A6 step 1 write nothing anywhere. **A6 steps 2 and 3 do
   write to TAP**: step 2 creates a run configuration and step 3 runs a collection that writes Anchore's data
   to the grid, both under TAP's built-in system actors. An agent runs those two steps only after the
   operator has said yes to them in so many words, on that host, for that run.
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
  **key** (the file is `<key>.secret.json`), not its contents;
- a settings file: copy `tap_plugin/anchore/schemas/examples/anchore.settings.example.json` from the
  installed package to a private path, and set `"account"` to the Anchore account to read. Leave every other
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

These lines carry key names and nesting only (`"str"`, `"int"`, `"list of N"` in place of every value), never
a value. A Dockerfile type is listed but never fetched; its row in the request table reads `not read` with
`retrieved file content is not read`, which is correct. Also send the request-table rows whose step is
`metadata`.

What the maintainers learn: whether Anchore's image metadata carries the label that names an image's source
repository, and in which type and shape, so the metadata read can be built from what this instance returns.

## A6: the envelope on run configurations, and one real collection

Since v0.2.0 an envelope may hold only `base_url`, `scheme`, `ca_bundle` and the credential fields. If it
still holds `account`, `scope`, `inventory_max_age_hours`, `limits`, `create`, `annotation_excluded_keys` or
`annotation_allowlist`, every run is refused.

### Step 1: check the envelope's key names, not its values

Print the top-level key names only:

    python -c "import json,sys; d=json.load(open(sys.argv[1])); print(sorted(d.get('data', d)))" <private dir>/<key>.secret.json

If any key other than `base_url`, `scheme`, `ca_bundle` and the credential fields appears, the operator must
remove it from the envelope (and keep its value for step 2). Moving keys out of the envelope is the
operator's edit; an agent should report the key names it found and wait.

Send back: the list of key names printed (names only).

### Step 2: create one run configuration (writes to TAP; operator's go required)

This step changes TAP: it creates a run configuration. Ask the operator before running it, and prefer the
operator doing it in the web UI.

The settings are the settings file from "Before you start", with any values the operator moved out of the
envelope copied in. `limits.run_time` must be `{"kind": "unlimited"}` or `{"kind": "minutes", "minutes": N}`.
Any secret-bearing annotation keys go in `annotation_excluded_keys`.

The operator uses the TAP web UI's run-configuration form for the `anchore:anchore` component (it draws
every setting). Only if the operator asks for the shell instead, run this in `python manage.py shell` on the
TAP host. It acts as TAP's bootloader actor, the same identity a boot profile uses to create configurations:

    import json
    from tap_auth.actors import BOOTLOADER, acting_as, get_builtin_actor
    from tap_cares.services.run_configuration import create_run_configuration
    settings = json.load(open("<settings file>"))
    with acting_as(get_builtin_actor(BOOTLOADER)):
        configuration = create_run_configuration(component="anchore:anchore", name="anchore field test", settings=settings, secret_ref="anchore:<key>")
    print(configuration.entity_id)

Send back: whether the configuration was created, and if it was refused, the refusal message with any
account name replaced by `<redacted>`.

### Step 3: run one collection and read its report (writes to TAP; operator's go required)

This step writes Anchore's data to the grid. Ask the operator before running it. The operator may instead
start the run from the web UI and give you the job; then run only the `print` lines below against it.

In `python manage.py shell`, acting as TAP's scheduler actor, the identity a scheduled run uses:

    from tap_auth.actors import SCHEDULER, acting_as, get_builtin_actor
    from tap_cares.models import Collector, RunConfiguration
    from tap_cares.services import run_collection
    from tap_grid.caller_context import CallerContext
    collector = Collector.objects.get(collector_registry="anchore:anchore")
    configuration = RunConfiguration.objects.get(entity_id="<the id printed in step 2>")
    with acting_as(get_builtin_actor(SCHEDULER)):
        job = run_collection(collector, run_configuration=configuration, caller_context=CallerContext(), manual_run=True, manual_run_source="field-test")
    job.refresh_from_db()
    print(job.status, job.conclusion)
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
- the component counts line as printed (findings, resolved, images read and not read, SBOMs, running image
  records, ECS links);
- the wall-clock time the run took.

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
