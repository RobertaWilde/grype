# Vulnerability DB Incremental Updates

The `update` package applies delta payloads and implements the schema and
content checks used by `grype db update`.

## Delta payload

A delta payload is an archive containing:

- `delta.json`: the format identifier, base/target schema versions, optional
  checksums, the target logical database fingerprint, and the build timestamp.
- `delta.sql`: the SQLite change script.

`GenerateDeltaScript` and `BuildDeltaDirectory` create this payload from two
built databases. The script synchronizes rows in every user table, including
inserts, updates, and deletes.

## Update invariants

1. The delta base schema must equal the active database schema.
2. The target schema must be readable by this client. A different model or a
   newer revision is rejected before hydration.
3. The delta is applied to a staged copy inside the DB cache root. The active
   database is not modified by a failing apply.
4. `db_metadata` is advanced to the target schema in the same transaction.
5. The staged database must pass structural checks.
6. If `targetFingerprint` is present, every table and row in the staged
   database must match the independently built target database.
7. Before activation, the curator compares real matcher results for a fixed
   probe catalog. A pure loss of matches is rejected by default.
8. The delta payload may add at most 30% more data movement than the base
   database. Larger payloads are rejected so an incremental update cannot
   exceed the 1.3x full-update budget.

## Activation and rollback

The curator holds `.update.lock` while checking, downloading, applying, and
activating an update. The lock is an atomic directory, so it serializes
goroutines and processes.

Activation is a two-rename swap:

1. `$DB_ROOT/6` -> `$DB_ROOT/6.previous`
2. staged directory -> `$DB_ROOT/6`

If the second rename fails, the first is reversed. A small journal
(`6.swap.json`) lets the next operation recover from a process crash between
the renames. `grype db rollback` validates `6.previous` before swapping it back
and retains the current database as the new previous generation.

Use either of these commands to roll back:

```sh
grype db rollback
grype db update --rollback
```
