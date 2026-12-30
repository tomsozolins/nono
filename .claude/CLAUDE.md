# Fork patches

This fork (tomsozolins/nono) follows upstream `main` (nolabs-ai/nono) and adds the patches below.
Each patch is one PR in this fork. Its PR description gives the purpose and the tests.

## Rules

- Open PRs only in tomsozolins/nono, never in nolabs-ai/nono.
- A new patch: open its PR and add its row here in the same PR.
- TODO: After each upstream release or sync, examine each row. If upstream has the change,
  open a PR that reverts the patch and removes its row.

## Build and test

The fork has no CI build or tests. Do them locally.

- Before you push a PR, run the checks in `AGENTS.md`.
- After a PR merges to `main`, build nono with Nix and push it to the `tomsozolins` Cachix cache:

```sh
nix build github:tomsozolins/nono/<commit> --print-out-paths | cachix push tomsozolins
```

Build by the exact commit, so that the store path is the same as the one home-manager evaluates.

## Patches

| PR | Patch | Upstream | Drop it when |
|---|---|---|---|
| https://github.com/tomsozolins/nono/pull/2 | Read the operation of a dotted `X-Amz-Target` (CloudTrail) | - | nono reads the operation of a dotted `X-Amz-Target` |
| https://github.com/tomsozolins/nono/pull/5 | Show the agent as blocked during a terminal approval, plus the root record | https://github.com/nolabs-ai/nono/pull/2459 | a nono or Herdr release shows the agent as blocked during a nono prompt |
| https://github.com/tomsozolins/nono/pull/6 | `session_choices` on terminal approval backends (stacked on #5) | - | nono has an option for the session choices |
| https://github.com/tomsozolins/nono/pull/27 | `session_choices` is off by default: every terminal approval asks `[y/N]` (needs #6) | - | #6 is dropped, or nono asks `[y/N]` by default |
| https://github.com/tomsozolins/nono/pull/7 | WebSocket `upgrades` on custom credential routes | https://github.com/nolabs-ai/nono/pull/2451 | a nono release includes upstream PR 2451 |
| https://github.com/tomsozolins/nono/pull/8 | `upgrades` on command policy credentials (stacked on #7) | https://github.com/nolabs-ai/nono/issues/2396 | nono supports `upgrades` on command policy credentials |
| https://github.com/tomsozolins/nono/pull/9 | `starts_with` argv matcher | - | nono can match a part of an argv token |
| https://github.com/tomsozolins/nono/pull/10 | `network.endpoint_policies` in command sandboxes: `{domain, endpoint_policy}` for hosts of `allow_domain` | - | nono supports endpoint policies in command sandbox networks |
| https://github.com/tomsozolins/nono/pull/19 | `caller_chain` on command approvals: a "Started by" line with the redacted launch argv of the callers | - | nono shows the commands that started the caller in a command approval |
| https://github.com/tomsozolins/nono/pull/21 | More than one argv matcher in an `invocation_policy` rule: all of them must match | - | nono can combine argv matchers in one rule |
| https://github.com/tomsozolins/nono/pull/23 | Unset `DEVELOPER_DIR` in the dev shell, so that `/usr/bin/python3` works in the tests | - | the upstream dev shell runs `/usr/bin/python3` without this change |
| https://github.com/tomsozolins/nono/pull/24 | `tls_ca = "kubeconfig:<absolute path>"`: trust each cluster CA for its own host, and make the file read-only for all sandboxes. Built in, instead of the external script `make-proxy-kubeconfig.py` of the [official example](https://github.com/nolabs-ai/nono/tree/main/tool-sandbox-examples/kubernetes) | - | nono can trust the cluster CAs of a kubeconfig |
| https://github.com/tomsozolins/nono/pull/26 | Pipe one mediated command into another without a hang, and start `capture` and stdio-limit commands reliably on macOS | https://github.com/nolabs-ai/nono/pull/2463 (only a part) | upstream marks inherited fds close-on-exec in the macOS launcher and keeps the handoff socket open until the launcher is done |
| https://github.com/tomsozolins/nono/pull/28 | Stop mediated tools on macOS when their command was killed or the session ends | - (related: https://github.com/nolabs-ai/nono/issues/2011) | nono stops the mediated tools itself |
| https://github.com/tomsozolins/nono/pull/30 | Drop the unused Nix `libiconv` from the macOS package and dev shell, and keep `NONO_LOG_FILE` out of `make`, so that the sandbox and CLI tests pass | - | the upstream flake links no Nix library into nono, and its tests ignore `NONO_LOG_FILE` |
| https://github.com/tomsozolins/nono/pull/32 | Let the URL helper wait 120 s for a slow browser opener, and widen the limits of `session_socket_auth` | - | the URL helper of nono waits longer than 5 s |
