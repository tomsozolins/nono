# Fork patches

This fork (tomsozolins/nono) follows upstream `main` (nolabs-ai/nono) and adds the patches below.
Each patch is one PR in this fork. Its PR description gives the purpose and the tests.

## Rules

- Open PRs only in tomsozolins/nono, never in nolabs-ai/nono.
- A new patch: open its PR and add its row here in the same PR.
- TODO: After each upstream release or sync, examine each row. If upstream has the change,
  open a PR that reverts the patch and removes its row.

## Patches

| PR | Patch | Upstream | Drop it when |
|---|---|---|---|
| https://github.com/tomsozolins/nono/pull/2 | Read the operation of a dotted `X-Amz-Target` (CloudTrail) | - | nono reads the operation of a dotted `X-Amz-Target` |
| https://github.com/tomsozolins/nono/pull/4 | `tls_ca = "kubeconfig:<path>"` trusts the cluster CAs of a kubeconfig | - | nono can trust kubeconfig cluster CAs |
| https://github.com/tomsozolins/nono/pull/5 | Show the agent as blocked during a terminal approval, plus the root record | https://github.com/nolabs-ai/nono/pull/2459 | a nono or Herdr release shows the agent as blocked during a nono prompt |
| https://github.com/tomsozolins/nono/pull/6 | `session_choices` on terminal approval backends (stacked on #5) | - | nono has an option for the session choices |
| https://github.com/tomsozolins/nono/pull/7 | WebSocket `upgrades` on custom credential routes | https://github.com/nolabs-ai/nono/pull/2451 | a nono release includes upstream PR 2451 |
| https://github.com/tomsozolins/nono/pull/8 | `upgrades` on command policy credentials (stacked on #7) | https://github.com/nolabs-ai/nono/issues/2396 | nono supports `upgrades` on command policy credentials |
| https://github.com/tomsozolins/nono/pull/9 | `starts_with` argv matcher | - | nono can match a part of an argv token |
| https://github.com/tomsozolins/nono/pull/10 | `{domain, endpoint_policy}` entries in command sandbox `network.allow_domain` | - | nono supports endpoint policies in command sandbox networks |
| https://github.com/tomsozolins/nono/pull/12 | Dev shell keeps the cargo cache in `.cargo-home/`; `.envrc` for direnv | - | upstream puts the dev shell cargo cache in the project |
