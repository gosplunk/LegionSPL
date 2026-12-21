> Current operator surface: Training Studio delivery, deployed from `/home/operator/LegionSPL-training-studio`. The historical monitoring-only restrictions below are superseded for pinned Granite managed v1.0.2; Jupiter training remains unverified. Preserve these historical results.

> Lab record. Host names, model choices, paths, results and procedures below refer to the original lab. Some require private fixtures or workers. For a new installation, follow the [current setup guide](../runbooks/initial_setup.md).

# Private Training Control

Open https://192.0.2.247:9443/training using the existing administrator login.
Granite now has a pinned managed worker adapter. Jupiter is deferred; its existing native
outbound protocol and accepted observations remain intact. No training is automatically started.

The current Granite operator guide specifies the qualified
construction, bounded prepared run, checkpoint contract, retention and NAS publication.
Deployment records the exact deployed source/image.
Prepared run binds the original parent and configuration.
Live verification separates browser/controller
acceptance from the still-unexecuted managed GPU run.

CLI uses the existing controller and ledger:

```sh
cd /home/operator/LegionSPL-training-granite
scripts/lab/legion-lab training
scripts/lab/legion-lab inspect JOB_ID
```

Training prepare creates immutable configuration only. The explicit Start reviewed Granite run
button or typed training_launch operation starts the detached worker. Training stop/pause/
checkpoint/exact-resume operations control that worker; ordinary Lab Control cancel/retry
controls operation dispatch and must not be confused with optimizer continuation.

Existing admin authorization and same-origin JSON protections remain. `/api/lab/training`
returns live bounded observations; `/api/lab/training-start` requires a prepared run ID and
matching configuration hash. UI, Model Lab, Lab Control, Synthetic Data and Companion keep
their existing databases, routes and authentication. No fake progress or loss records exist.

Rollback, only while deployment ownership and idle checks pass:

```sh
python3 /home/operator/LegionSPL-training-granite/scripts/lab/training-rollback.py
```

This restores the preceding d1d8f014 UI/lab-worker images, preserves current volumes/receipts,
and does not stop a detached trainer. Do not roll back while a managed trainer is active.
The local pre-change SQLite backup is recovery insurance, never a replacement for newer
receipts. Physical rollback is not exercised. Source stays private with no Git remote;
only the established private NAS delivery is authorized. Credentials, live databases and
worker-local model/auxiliary files are excluded from source/evidence bundles.

Historical monitoring-only and Jupiter qualification records remain in their dated reports.
The old raw-native NF4 STOP is immutable failure evidence; only the exact candidate-v2
construction has the accepted identity and one-update qualification.
