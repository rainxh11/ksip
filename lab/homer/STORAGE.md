# Synthetic HOMER storage qualification

Run `sh lab/homer/storage.sh` from a Docker-capable host, with the images and
fixture described in `lab/homer/README.md` already installed and the lab subnet
free. The pinned 11.0.393 installer downloads DuckDB extensions into a newly
created disposable volume. The test does not use existing data, and no generated
data or credentials are checked in. Only the two named volumes and containers
created by this run are removed. An interrupted or forcibly killed shell may
need manual cleanup of its own `ksip-homer-storage-<pid>` project and volumes;
inspect ownership first. Never run against a real lake.

The test creates the original lake with 11.0.393, verifies the running image ID,
seeds two HEP OPTIONS records (current and two days old), stops the collector
and rejects offline copies above 256 MiB. It reopens the same-size copy with
11.0.393, upgrades to 11.0.394, writes new synthetic records, runs the latter's
one-day manual maintenance command offline, then reopens with 11.0.393. Search
checks and fresh-session rejected-login checks use the real HOMER CLI. The
original snapshot must restore both originals without the new record. A final
test copies the synthetic lake into a container-local 256 MiB tmpfs, fills only
that mount, runs one SIPp call through KSIP, removes the filler and searches a
newly ingested synthetic record. Its container is limited to 768 MiB memory.
The copy includes the extension store, catalog, settings and parquet files;
the apparent byte readings include extensions and are not bytes per SIP record.

On 2026-12-27, `storage.sh` exited 0. Four invalid-login checks returned 401,
and 14 search assertions passed. On the original and on the copy,
both initial records were found on the old release, the new release found the
existing and new recent records, and manual retention removed the old record
while retaining the recent one. After rollback, the new recent record remained
searchable and the aged record remained absent. Independent `du -sb` readings
of the stopped source and copy each reported 190,475,521 bytes. The tmpfs
reported 186,088 KiB used of 262,144 KiB before pressure, 262,144 KiB used and
zero free at pressure, and 186,088 KiB used after removing the filler. One
SIPp call succeeded during pressure and one new synthetic fixture was found
afterward. Cleanup left no matching project containers, network, or volumes.
The Linux-container shell syntax and Python AST checks also exited 0.

This is partial evidence for SEC-07, OBS-08 and H3, not acceptance of those
gates. Rehearsing one version pair on these fixtures gives no general rollback guarantee.
Retention was manually invoked on one default-event table, not scheduled, and
logical search expiry does not establish physical erasure. The single offline
copy is not a qualified bounded backup policy or restore across all datasets.
The footprint sample is not a load benchmark, growth rate or capacity estimate.
The full tmpfs proves the mount was full and SIP continued for one call; it
does not establish a particular HOMER write failure, loss accounting, alerting,
or durable recovery. Search buffering is enabled, so the recovery search alone
does not prove the new record survived a restart. No call media, tenant
isolation, production traffic, or production readiness is claimed.
