# Grok Bot Rex onboarding

Grok Bot uses the Rex CLI to reach one existing Rex server that Andrew approves for the pilot. The installer sets up a private Unix socket and a local host registry under the bot account. The managed connector supplies the outbound route. Keep Rex nodes untagged and the approved server's owner-only authentication in place. Leave all network and Tailscale settings on `nzxt` untouched throughout setup, testing, and withdrawal.

| Checkpoint | Evidence | Operator status |
| --- | --- | --- |
| Local install | The pinned executable passes version checks and the private socket serves exactly the approved declarations. An identical rerun preserves the active configuration and any prior backup. | Pending on the Grok Bot box |
| Live pilot | Andrew approves the host and server-account access. Operator evidence confirms the connector, identity, effective policy, one-host trial, reconnect, replacement, and withdrawal. | Pending Andrew's approval and operator evidence |

## Prepare the bot account

- Use a dedicated non-root Grok Bot account on Linux x86_64 or aarch64 with Bash and Python 3.9 or newer. Use Git for the authenticated checkout and `curl` for the optional HTTPS download. Check out the approved Rex Fleet commit that includes `scripts/install-grok-rex.sh`.
- Use the approved Rex 1.0.1 executable for that platform, API revision 31. Obtain it through an operator-verified provisioning channel or use a pinned vendor URL for the raw executable and an independently approved SHA-256 digest. The installer checks the digest on the download path before executing the binary. On the local binary path, verify provenance through provisioning before passing its absolute path. Record the approved executable digest and version.
- Record the approved Rex hostname, HTTPS origin and port, expected server identity, and approved label in the provisioning inputs. Use an explicit HTTPS origin such as `https://pilot.example.invalid:443` with no path, trailing slash, user info, query, or fragment. Labels start with a letter and contain up to 63 letters, digits, or hyphens. Labels are unique ignoring case and origins must also be unique. Supply one declaration for the pilot.
- Choose a short, absolute, symlink-free prefix below the bot account's home. The prefix and its managed directories must be private and owned by the bot account. Keep the prefix on storage that survives ordinary updates. It contains `bin/rex`, `config/init.lua`, `state/`, `run/server.sock`, and `installed.json`. A changed successful install also saves the previous binary, config, and manifest in `previous.tar`. Recreate the socket on startup by rerunning setup if needed. Keep the checkout pin, binary source and verification data, host inputs, and bot service environment in provisioning so an empty replacement can rebuild them.
- Use the connector's supported provisioning integration and Andrew-approved secret store for enrollment material. Have Andrew record the approved secret reference, provisioning method, expiry, and rotation owner before use. Keep credential values out of Git, host URLs, arguments, shell traces, and ordinary logs. The installer takes Rex client inputs only. Supply any enrollment secret through the connector's supported secret injection mechanism.

## Install and verify the local socket

Run from the approved checkout under the bot account. Set `APPROVED_REX_BINARY`, `PILOT_LABEL`, and `PILOT_ORIGIN` from the approved inputs. Persist the same account and environment in the bot service.

```bash
prefix="$HOME/.grok-rex"
unset REX_HOME REX_SERVER REX_SESSION REX_CLIENT REX_BLOCK
export REX_RUNTIME_DIR="$prefix/run" REX_CONFIG="$prefix/config/init.lua"
export XDG_CONFIG_HOME="$prefix/config" XDG_STATE_HOME="$prefix/state"

bash scripts/install-grok-rex.sh --version 1.0.1 --prefix "$prefix" \
  --binary "$APPROVED_REX_BINARY" --host "$PILOT_LABEL" "$PILOT_ORIGIN"
```

For an approved download, use these flags with the same account, environment, and inputs.

```bash
bash scripts/install-grok-rex.sh --version 1.0.1 --prefix "$prefix" \
  --artifact-url "$APPROVED_REX_ARTIFACT_URL" --sha256 "$APPROVED_REX_SHA256" \
  --host "$PILOT_LABEL" "$PILOT_ORIGIN"
```

Setup creates or reloads the private socket-only instance, checks the config, and verifies its live local registry. A conflicting unmanaged file or registry entry stops setup. A failed activation or registry check triggers a restore of installer-owned files. If the installer reports that rollback could not be verified, stop bot Rex use and follow the local restore procedure below.

```bash
rex_bin="$prefix/bin/rex"
local_socket="unix://$prefix/run/server.sock"
"$rex_bin" --autostart=false version --json
"$rex_bin" --autostart=false -S "$local_socket" server status --json
"$rex_bin" --autostart=false hosts list --json
```

Require the installer's local verification success message. Confirm the Rex version, the expected private socket, disabled Tailscale, and only Unix-socket listeners, and a reached local registry with the exact expected IDs, labels, origins, and `init.lua` sources. Require no warnings, held entries, or external declarations. Repeat the same installer invocation and local checks. Compare the version, binary and config digests, manifest, and registry entries. If `previous.tar` existed, verify its digest is unchanged. The local success message leaves live reachability pending.

## Qualify the managed connector

1. Before Andrew enables enrollment or sharing, record the existing-client [baseline](#one-host-pilot) and have him approve the pilot endpoint, required TCP port set, and the Rex server account's full session-control capability. An admitted client can launch programs as that account. Record the server's installed Rex and Tailscale versions, listener mode, expected machine and account identity, and the baseline client. Confirm the listener is the existing owner-only HTTPS endpoint. [Rex remote access and owner checks](https://www.superlogical.com/rex/docs/linux/remote-access#who-can-connect).
2. Identify the connector product and mode, how the stock Rex CLI gets its outbound route, its enrolled user, its authentication and expiry process, and the state and secret references available after an image replacement. Prefer the managed connector when it can provision fresh untagged nodes owned by the same Tailscale user as the Rex listener. If the connector needs fresh enrollment, have Andrew approve an untagged user-owned credential with an agreed expiry and rotation process. Use ephemeral enrollment only if the connector supports it. An untagged node inherits the enrolling user's network policy. [Tailscale auth keys](https://tailscale.com/docs/features/access-control/auth-keys).
3. Review the union of matching grants and ACLs, including broad user, group, and wildcard entries. Check the initial node and a fresh untagged node against the intended destination and port. Include a policy test for a destination or port outside that scope, or an Andrew-approved read-only check. The local host registry is a convenience for discovery. Network policy enforces the destination boundary. Require scope that survives node churn without per-node rules or restricting existing clients. [Tailscale grants](https://tailscale.com/docs/features/access-control/grants/grants-explained).
4. From the actual bot process's account and network namespace, verify DNS and TLS for the approved origin, with normal certificate validation. Run the explicit Rex identity request in the pilot and compare the response to the expected server and account. Verify the caller principal used by the installed Rex listener against its expected Tailscale owner. Where available, have the approved server operator observe the bot connection in `rex client ls` and capture the principal. If that view is unavailable, obtain equivalent evidence from the listener or connector that correlates the admitted connection to the expected owner. Record client and server Rex versions and API revisions, the available command flags, and the response shapes for discovery, identity, listing, and session creation. Use the read-only responses before permitting a session write.
5. Stop qualification if ownership, server identity, capability approval, effective scope, or CLI compatibility cannot be established. A `tsnet` client is a candidate only when the installed versions offer a supported outbound route usable by stock Rex and the correct principal reaches the listener. Rex's `--tailscale` starts a server listener. Keep the bot local listener socket-only. [Tailscale tsnet API](https://tailscale.com/docs/reference/tsnet-server-api), [Rex listener modes](https://www.superlogical.com/rex/docs/linux/remote-access#built-in-tailscale).

### Device-sharing fallback

If the managed connector fails qualification, Andrew can evaluate sharing only the approved Rex device into a separate tailnet. Before proceeding, confirm the intended port is allowed under both tailnet policies, only the approved device is shared, and the bot reaches its expected HTTPS origin. Verify the principal Rex actually admits using the same listener and owner checks. A share acceptance or a matching displayed email provides supporting context. Require an admitted owner principal, the different-owner denial, a passing scope check, and a passing existing-client baseline before accepting the fallback. Stop the rollout and record the failed prerequisite if neither route qualifies. [Tailscale device sharing](https://tailscale.com/docs/features/sharing).

## One-host pilot

1. From the approved existing client, record a timestamp and run the following read-only baseline using its configured Rex client and the Andrew-approved target. Use the same client, target, and commands after the churn checks and after withdrawal. Compare target identity and successful session-list responses, allowing for normal changes in sessions.

   ```bash
   rex --autostart=false --timeout 10s -S "$BASELINE_TARGET" whoami --json
   rex --autostart=false --timeout 10s -S "$BASELINE_TARGET" ls --json
   ```

2. Once Andrew authorizes the trial and the approved route is enabled, use the [bot environment](#install-and-verify-the-local-socket). Verify each output before continuing. Require only the expected configured origin in discovery and a reachable check row for the chosen label. Compare the explicit identity response with the approved server and account before listing sessions. A successful host-check exit code alone is insufficient evidence of reachability.

   ```bash
   "$rex_bin" --autostart=false hosts list --json
   "$rex_bin" --autostart=false --timeout 10s hosts check --json "$PILOT_LABEL"
   "$rex_bin" --autostart=false --timeout 10s -S "$PILOT_LABEL" whoami --json
   "$rex_bin" --autostart=false --timeout 10s -S "$PILOT_LABEL" ls --json
   ```

3. From an approved test client with a different Tailscale owner and permitted reachability to this endpoint, run `rex --autostart=false --timeout 10s -S "$PILOT_ORIGIN" whoami --json`. Require explicit authentication denial from Rex. Record a DNS, connection, TLS, or policy failure as a transport result and leave the Rex denial pending. Keep owner-only authentication in place. Check the out-of-scope host or port through policy tests or the approved read-only check and record the network result independently.
4. Choose a unique label and verify it is absent from the session listing. Create one disposable session using the approved endpoint.

   ```bash
   trial_label="grok-rex-pilot-$(date -u +%Y%m%dT%H%M%SZ)-$$"
   "$rex_bin" --autostart=false --timeout 10s -S "$PILOT_LABEL" \
     new --json --keep-open "$trial_label" -- printf '%s\n' grok-rex-ok
   ```

   Record `session_id` from `new --json`, then confirm that exact ID and label in the `sessions` list from `ls --json`. Set `TRIAL_SESSION_ID` to that verified ID. If creation times out or returns incomplete JSON, stop creating sessions. From the existing authorized client, reconcile the unique label against the pre-trial list and confirm the exact ID before cleanup. Use that client and its approved target if the bot loses access.

   ```bash
   "$rex_bin" --autostart=false --timeout 10s -S "$PILOT_LABEL" kill "$TRIAL_SESSION_ID"
   "$rex_bin" --autostart=false --timeout 10s -S "$PILOT_LABEL" ls --json
   ```

   Confirm the exact ID is absent. Leave all other sessions alone.

### Reconnect and replace

- For a same-box reconnect, use the connector's supported reconnect procedure and confirm it created a different untagged node. Confirm the admitted owner and the same destination and port boundary. Repeat discovery, reachability, identity, and session listing. Record the old and new node identifiers in redacted form. Have Andrew remove stale pilot nodes after identifying which node is active.
- For a clean replacement, apply the pinned checkout, verified Rex input, approved declaration, and account environment to an empty prefix. Restore access through the approved provisioning integration and secret reference. Repeat the local install checks and the same discovery, reachability, identity, listing, and policy checks. Record how the new untagged node was enrolled and verify that neither the replacement nor reconnect required node-specific changes to the fleet registry or policy.
- Repeat the existing-client baseline after the churn checks. Rehearse withdrawal within the approved pilot and verify the baseline and bot denial afterward. Finish the live checkpoint only when all checks have evidence.

## Stop and withdraw

Stop on an existing-client regression, unexpected destination or port reachability, a wrong identity or authentication result, missing authorization, a compromised or unusable credential, failed local restore, or an unresolved test session. Record the failed check and pause bot jobs. Immediately disable access if there is an exposure. Use the prior authorized client to identify and remove the trial session by exact ID and verify its absence.

1. Disable automatic connector enrollment and disconnect the bot connector. If using the fallback, Andrew removes the pilot device share and pending invitations in both relevant management contexts. Andrew removes the active and stale pilot nodes and revokes pilot enrollment credentials. Revocation prevents future use of the key. Devices already enrolled need their own removal. Andrew reverts only pilot-specific policy changes and verifies existing grants are back at their baseline. Leave `nzxt` network and Tailscale settings untouched. [Tailscale key revocation](https://tailscale.com/docs/features/access-control/auth-keys), [Tailscale device sharing](https://tailscale.com/docs/features/sharing).
2. Pause the bot service's Rex start or setup hooks. If the private socket is running, stop it from the bot account using `"$rex_bin" --autostart=false -S "$local_socket" server stop --if-idle`. Resolve any active local sessions or clients before stopping. Keep prior local artifacts or restore them as described below. For a first install, remove only installer-owned files after the server has stopped. Keep unrelated account files and pre-existing Rex state. Remove the bot service's pilot environment entries and secret references once they are withdrawn.
3. Repeat the existing-client baseline. Confirm bot access to the pilot Rex endpoint is denied or unavailable from the original bot runtime, and record the failure layer. A temporary DNS failure alone is insufficient. Confirm the revoked connector enrollment or share and removal of the pilot nodes in the console. Record the session cleanup, final policy snapshot or test result, and the baseline outcome.

Plan credential rotation before expiry. Andrew issues or approves the replacement through the same secret integration, verifies scope and owner on a fresh untagged node, and retires the superseded credential and stale nodes. Track enrollment credential expiry and node expiry separately. If a replacement cannot be qualified inside the existing scope, keep the bot disconnected. [Tailscale auth keys](https://tailscale.com/docs/features/access-control/auth-keys).

### Restore prior local files

The installer restores its prior files automatically when activation fails and verifies the old registry if it attempted a reload. For an operator rollback after a successful change, stop the private socket and keep a private copy of the current managed files for recovery. Inspect the installer-owned `previous.tar` and extract only `bin/rex`, `config/init.lua`, and `installed.json` into a fresh private staging directory. Verify the binary and config digests against the saved manifest, verify the binary against the prior approved input, and compare the host declarations with the approved pre-pilot set. Restore all three files together into the stopped prefix under the same account with private permissions. For an approved local restart, reapply the previous pinned inputs with the installer and verify the restored private socket and registry. During withdrawal, keep the connector and pilot access disabled.

## Redacted evidence checklist

Keep only the fields needed to substantiate the checks. Omit keys, invitations, secret values, unrelated session details, and sensitive console output. Use consistent redacted names to correlate the host, principal, and before-and-after observations.

| Evidence to record | Status |
| --- | --- |
| Approved checkout and installer pin, Rex platform/API versions and executable digest, account and persistence paths, approved label and origin, and local install and identical-rerun results | Pending bot install |
| Andrew's host and server-account capability approval, baseline client, expected server identity, connector and image details, credential lifecycle and approved secret reference | Pending operator qualification |
| Actual admitted principal, untagged nodes, effective grants and ACLs for initial and replacement nodes, intended destination and ports, and out-of-scope policy result | Pending operator qualification |
| Discovery and reachability rows, explicit target identity, session list success, unique trial label and exact ID, cleanup confirmation, and different-owner Rex denial or separately recorded transport failure | Pending pilot |
| Reconnect and clean replacement results, old and new node evidence, stale-node cleanup, and confirmation that no node-specific policy or registry edits were needed | Pending pilot |
| Matching existing-client baseline before and after, withdrawal actions by Andrew, restored local files if applicable, denied bot access, and confirmation of zero `nzxt` network or Tailscale changes | Pending pilot |
