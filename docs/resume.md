# Crash and resume

A run that crashes resumes at the first step that is not done. It does not repeat a side effect that was saved with a checkpoint. This page shows the code and the test behind that rule.

## Statuses

`RunStatus` in `crates/aegis-core/src/run.rs` has 5 values. The text in brackets is stored in the `runs` table.

| From | Allowed next status |
| --- | --- |
| `Pending` (`pending`) | `Running`, `Failed` |
| `Running` (`running`) | `WaitingForTool`, `Done`, `Failed` |
| `WaitingForTool` (`waiting_for_tool`) | `Running`, `Failed` |
| `Done` (`done`) | none |
| `Failed` (`failed`) | none |

`Done` and `Failed` are terminal. `can_transition_to` holds these rules, and any other change returns `StateError::InvalidRunTransition`.

A step has its own status: `pending`, `running`, `done` or `failed`.

`WaitingForTool` is the status of a run between two steps. `finish_step` sets it when another step remains, and sets `Done` after the last step.

## Step commit

`PostgresStore` in `crates/aegis-postgres/src/lib.rs` puts every state change in one transaction. `complete_step` does this in a single transaction:

1. Locks the run row with `SELECT ... FOR UPDATE` and checks the transition.
2. Updates the run status in `runs`.
3. Marks the step `done` in `steps`.
4. Inserts the step state in `checkpoints`.
5. Inserts the effect key in `side_effects`, when the step has one.

All of it is saved, or none of it. There is no moment when a step is `done` without a checkpoint, or when its `side_effects` row exists without the checkpoint. The `UNIQUE (run_id, step_index)` rule in `migrations/0001_init.sql` also stops a second checkpoint for the same step.

`start_step` is a separate transaction, committed before the step does its work. This is why a crash can leave a step `running`.

## Resume

There is no separate resume command. Call `execute_run` in `crates/aegis-core/src/store.rs` again with the same run id:

1. Load the run. Return it unchanged if it is `Done` or `Failed`.
2. Move it to `Running` if it is `Pending` or `WaitingForTool`. A run that crashed inside a step is already `Running`.
3. Ask `resume_index` for the first step that is not `done`. Done steps must come first. A done step after an unfinished step returns `StateError::NonContiguousDoneSteps`.
4. Start that step, execute it and call `complete_step`.
5. Repeat until `resume_index` returns `None`. The run is then `Done`.

What happens to a step depends on where the crash was:

| Crash | Saved state | On resume |
| --- | --- | --- |
| Before `start_step` commits | Step `pending`, no checkpoint | The step runs |
| After `start_step`, before `complete_step` commits | Step `running`, no checkpoint | The step runs again |
| After `complete_step` commits | Step `done`, one checkpoint | The step is skipped |

If the executor returns an error, that is not a crash. `fail_step` marks the step and the run `failed`, and `execute_run` will not run them again.

### What the rule covers

The rule covers effects recorded through `complete_step`. In the second row of the table, the executor may already have called something outside Postgres, such as an HTTP API. Aegis cannot roll that call back, and the step runs again. A tool that changes an outside system needs its own protection, such as an idempotency key.

## Crash test

`crash_resume_applies_side_effect_once_and_finishes_run` in `crates/aegis-postgres/tests/crash_resume.rs` runs 3 steps: `load_context`, `call_tool` and `summarize`.

1. A worker thread opens its own connection, reports its backend pid and calls `execute_run`.
2. The worker stops inside `call_tool`, before the checkpoint is saved.
3. A second connection kills the worker's connection with `pg_terminate_backend`.
4. The worker continues, fails to save the step and returns an error.
5. The test checks the saved state: run `running`, step 0 `done`, step 1 `running`, step 2 `pending`, one checkpoint and no side effect row.
6. The test calls `execute_run` on a new connection.

At the end the run is `done`, with 3 checkpoints and one side effect row. `load_context` and `summarize` were called once. `call_tool` was called twice, once before the crash and once on resume.

`resume_from_checkpoint_skips_finished_steps` in the same file covers the simple case: the first step is already done, so only the second one runs.

## Run it locally

Start a Postgres container:

```
docker run --rm -d --name aegis-test-postgres \
  -e POSTGRES_USER=postgres -e POSTGRES_PASSWORD=postgres \
  -e POSTGRES_DB=aegis_test -p 127.0.0.1:55432:5432 postgres:16
```

Run the crash tests:

```
AEGIS_TEST_DATABASE_URL=postgres://postgres:postgres@127.0.0.1:55432/aegis_test \
  cargo test -p aegis-postgres --test crash_resume
```

The tests apply the migrations. Without `AEGIS_TEST_DATABASE_URL` they pass without checking anything and print a SKIPPED line. Add `-- --nocapture` to see it.

Stop the container when you finish. The `--rm` flag removes it with its data:

```
docker stop aegis-test-postgres
```
