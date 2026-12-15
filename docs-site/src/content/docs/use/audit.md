---
title: The audit ledger
description: What was done, under which policy, and what the provider said.
---

When you ask what an agent actually did, the ledger should answer without making
you reconstruct the day from provider dashboards. Start with the newest effects:

```sh
stk audit                 # the most recent effects
stk audit --limit 200
stk audit --json
```

```
  Oct 15 02:20:28  github     create_issue             approval 201 Created
                   POST /repos/you/your-repo/issues · credential: sha256:40a7a1d2319d
  Oct 15 02:20:15  github     get_user                 agent    200 OK
                   GET /user · credential: sha256:40a7a1d2319d
```

Each line records the service, the capability **by the name you set policy on**,
the policy that applied, and what the provider answered.

You can now connect an effect to the policy that allowed it and the provider
response that followed, while the credential remains a fingerprint.

A row for a service governed by grants also names the agent the request was
for (`principal`) and the version of the grants that decided it
(`policy_version`), and the grants' decision (`access_rule`, `access:` in the
text view). For an allowed request its rule stays the local rule that allowed
it; for a refusal by the grants its rule is the `access:` rule that refused it.
A git push on such a service also carries `refs`, each ref of the push with its
decision (`<ref> allow` or `<ref> <rule id>`, a `refs:` line in the text view).
A git request that sent no credential is answered with a `401` challenge and
recorded as a denial (`access:no-principal`). The branch reads the broker makes
to decide a push are not recorded as rows of their own; the push's row carries
their outcome in `refs`.
Rows for any other service carry none of these keys.

An agent asking for access ([Asking for access](/use/access-grants/#asking-for-access))
writes a row with the capability `(access request)`, the agent, the request's
id (`request_id`) when accounts named one, and the outcome, never the reason
the agent gave.

## No credential is ever recorded

What is kept about the credential is a fingerprint, or the name of the operation
that replaced it — never the value. A signed request carries no token at all, so
naming the operation is the honest answer there. There is a test for every
scheme.

## Where it lives

We keep one ledger for every local entry point, so the CLI and browser cannot
develop competing memories of the same request.

An append-only file in the state directory, owner-only. Every process writes the
same one — a broker, the daemon, an MCP server — so `stk audit` and the web
interface cannot disagree about what happened.

It rotates at 8 MB keeping one generation, because an unbounded audit log on a
small server is an outage. If you need more history, ship the file somewhere
before it rotates.

A line that cannot be parsed is skipped rather than fatal. A process killed
mid-write leaves one incomplete record, and a ledger that refuses to open
because of its last line has lost everything before it.

## Hosts outside policy

For an unconfigured host, we record only what the broker was actually in a
position to know. The distinction matters when you read the row later:

A connection to a host you have not configured is recorded too, but only as far
as the broker can see it:

- **With no `egress:`**, it is tunnelled unopened and recorded as
  `tunnelled, not decided`, with the host. The broker never sees inside it,
  which is what keeps interception's blast radius equal to your service list.
- **With an [`egress:`](/use/mcp-serve/#egress-decided-by-address) policy**, it
  is decided by address, and recorded allowed or refused with the rule that
  decided it and the address dialled.
- **With `methods:` in that egress**, the tunnel is opened with the broker's CA,
  so each request's method and path are checked and recorded as well.

## What is not recorded

The credential, ever. And, for a host outside policy whose egress has no
`methods:`, what went through the tunnel: its method, path and body are not
seen, only the host and the address.

That is the ledger's boundary: enough to explain the decision, never a secret,
and no invented detail from inside a tunnel the broker did not open.
