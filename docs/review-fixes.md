# Review fixes, 2026-11-28

The initial commit passed 175 tests but failed at several real protocol boundaries.
This revision fixes the eight issues found in the publication review:

| Boundary | Before | After / verification |
| --- | --- | --- |
| Observer → collector | META dropped and LINK truncated | Complete snapshot preserved; real local sysfs output parsed through actual collector shell command, including a quoted path |
| Installer environment | Default LAN list executed as a command | Literal shell assignments, atomic environment write, syntax and source checks; spaces/apostrophes/metacharacters round-trip |
| Persistent guard | Empty configuration allowed action | Empty, missing, volatile, root and read-only mounts refuse; subdirectories accepted; receipt and cooldown survive RAM-state loss |
| WAN carrier | Up classified as fault | Up/down/read failure tested against the built-in predicate |
| Controller PUT | HTTP 204 raised JSONDecodeError | Empty success handled; GET verifies selected node before throughput verification; mismatch reports unverified |
| Investigation receipt | Claimed two tools were called | Evidence supplied inline; receipt lists supplied fields and a reproducible packet hash |
| Remote checks | Local existence test could overwrite operator probes | Existence tested remotely; existing content preserved |
| Cron instructions | Unbound variable; existing jobs not reliably retained | Executable recipe tested twice for idempotence and unrelated-job preservation |

Also, the observer loads the installed interface settings so custom interface
names apply to both guard and observer.

Validation: 190 tests passed (175 before the fixes, 15 added);
`ruff check src tests` and shell syntax checks passed. No production
router configuration was changed. Controller/service failures use isolated fixtures;
the observer contract test reads actual local Linux sysfs and /proc. No local model
was invoked. This is functional regression evidence, not a GB10 benchmark or proof
of an unattended production deployment.
