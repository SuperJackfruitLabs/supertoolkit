---
title: Access grants from accounts
description: Let accounts decide which repositories each agent may touch and with which verbs, while the broker keeps the credential and enforces it. The access block, the placeholder per agent, every refusal and what the audit row carries.
---

A forge service normally lists the repositories it may reach. When many agents
share a node, the better question is which agent may do what, and the answer
belongs in the accounts service, where an operator can change it without
touching a policy file. A service marked `system: forge` takes its repository
decisions from grants read from accounts. The broker still holds every
credential and still enforces the local preset first: accounts decides who may
do what, the broker decides whether a request is allowed.

## Configure it

```yaml
access:
  accounts: https://accounts.example.test
  principals:
    - prn_0123456789abcdef0123
    - prn_fedcba9876543210fedc
  refresh: 60s     # optional, default 60s
  max_age: 15m     # optional, default 15m; not shorter than refresh

services:
  forge:
    kind: forge
    provider: forgejo
    host: forge.example.test
    system: forge
    preset: read
```

- `accounts` is the `https://` address of the accounts service.
- `principals` lists the agents this node serves, at most 200.
- `refresh` is how often the grants are read; `max_age` is how old they may
  get before only `read` is still allowed.
- The service leaves out `repositories`: grants name them.

Without an `access:` block the policy behaves exactly as it did.

Store the credential accounts issued for this node (`svc_…:<secret>`) once,
read from stdin like any other credential:

```sh
stk connect access
```

It is sealed in the store, read again at each refresh, and never printed. To
give one agent its own credential on the governed service, instead of the
shared one:

```sh
stk connect forge --principal prn_0123456789abcdef0123
```

## Run an agent as one principal

Every request to a governed service must say which agent it is for. Start the
agent with its principal, and it gets that agent's placeholder in the
service's variable:

```sh
stk run --principal prn_0123456789abcdef0123 -- my-agent
stk env --principal prn_0123456789abcdef0123     # for a fixed proxy (stk serve)
```

The placeholder is `stk:ref:<service>:v1:<principal>`. It is not a credential;
the broker swaps it for the real one only after the request is allowed.

## How a request is decided

1. The placeholder must name an agent that the `access:` block lists.
2. The preset and `rules:` decide, as for every forge service. A refusal here
   carries the preset's or the rule's own id.
3. The agent's grants decide: the verb the request needs, on the repository it
   names. Verbs nest: `propose` includes `comment`, which includes `read`;
   `publish` and `admin` include nothing. An exact `owner/repo` grant always
   matches; `owner/*` matches every repository of the owner except those the
   forge marks with the topic `agents-closed`, and if that list cannot be read
   every repository counts as closed, so only exact grants pass.

Both the local policy and the grants must allow the request. Grants never
widen the preset.

### Grants that are not fresh

The grants are refreshed in the background by the running process: `stk serve`
or `stk run`, for as long as it runs. A refresh that fails keeps the last good
grants and writes a line to the process's stderr (the first failure, then at
most one per ten refresh intervals, and one when refreshing works again).
Grants older than `max_age` still allow `read` and refuse everything else.

## Refusals

A refusal is a `403` with a plain-text body naming the rule, and nothing is
sent to the provider:

```
supertoolkit denied this request: rule access:no-grant (no grant gives propose on this repository). Nothing was sent.
```

| Rule | When |
|---|---|
| `access:not-configured` | the broker has no grants to decide a governed service with |
| `access:no-principal` | the placeholder names no agent |
| `access:unknown-principal` | the agent is not in this node's `principals`, or accounts does not know it |
| `access:not-loaded` | no grants have loaded yet |
| `access:suspended` | accounts says the agent is suspended |
| `access:stale` | the grants are older than `max_age` and the request needs more than `read` |
| `access:no-verb` | the request names no repository verb, such as a `DELETE` |
| `access:no-grant` | no unexpired grant gives the verb on that repository |

An allowed request records `access:identity` (an identity read such as
`GET /user`) or `access:` followed by the source of the grant that allowed it.

## What the audit row carries

`stk audit` and `stk audit --json` show, for a governed service, the agent
(`principal`) and the version of the grants that decided the request
(`policy_version`), beside the usual rule. They never show a credential, the
accounts credential included.

## Change it while it runs

`stk reload` (or `SIGHUP`) re-reads the policy file. If the `access:` block is
the same, the running grants are kept untouched. If it changed (the address,
the principals, `refresh` or `max_age`), the refresher is replaced: the new one
loads the grants once and is swapped in, so there is no gap, and if that load
fails every request is refused as `access:not-loaded` until a refresh works.
`stk reload` reports `access block changed`. When that load fails the reload still succeeds and also reports
`access grants did not load: <reason>` (`access_error` in `--json`).

## Check it

```sh
stk doctor
```

prints `access: policy version 7, refreshed 12s ago`, or `access: not loaded
(<reason>)` when the running `stk serve` has none, and nothing else about the
credential.

## The node fence

The broker identifies an agent by the placeholder it presents. Until each agent
runs as its own OS user, any agent on a node can claim any principal configured
on that node. Grants bound what a principal may do, not which agent may be it,
so list in a node's `principals` only agents that share its trust.
