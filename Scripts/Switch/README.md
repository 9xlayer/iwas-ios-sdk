# Interrupted account switch

Run from the SDK root with a disposable virtual device. The runner installs a randomly named test app, then uninstalls it on exit. Use a disposable simulator because Keychain items may survive app removal.

Run `bash Scripts/Switch/run.sh "$SIMULATOR_UDID"` with a booted simulator identifier.

The synthetic transport receives the first Switch POST, writes a digest of its idempotency key and CSR, and withholds the response. The host terminates the running process and opens the same app again. The probe checks that the source is fenced, the incoming account has no receipt yet, unrelated account pairs cannot recover the ID and an unconfirmed switch sends nothing. The runner then signals explicit confirmation. The retry must use the same operation and CSR with a new grant. Repeating the completed operation must reuse the local receipt without another request.

For the demo, sign back in to the original account, select Switch account, supply the same verified incoming account and a fresh session token, then confirm. The destination provisioner can look up a pending source ID only for that pair. Use it exclusively for this confirmation. Never retry from a startup handler. If the pair cannot be resolved or the retry window elapsed, reconcile with the backend. The probe does not contact staging or establish server-side exactly-once processing.
