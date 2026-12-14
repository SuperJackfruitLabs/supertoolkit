# Access grants from accounts

Design note for the `access:` block, a forge service with `system: forge`, and the grants the
broker reads from the accounts service. The user-facing page is
[Access grants from accounts](/use/access-grants/) on the docs site; this note is the reasoning and
the table of refusals.

## Who decides what

**Accounts decides who may do what.** It holds, for each agent (a principal, `prn_` and 20
lowercase hex digits), a status (`active`, `suspended` or unknown) and a list of grants: a system
(`forge`), a resource (`owner/repo` or `owner/*`), the verbs it gives, an optional expiry and the
source that produced it (a post or an individual grant). The broker reads that list; it never
writes one and never invents one.

**The broker decides whether a request is allowed, and keeps the credential.** On a service
governed by grants (`system: forge`) it first checks who is asking, then asks two questions, in
this order, and both must say yes:

0. Who: the request asks the forge to act as no other user (`access:sudo`: no `Sudo` header, no
   `sudo` query parameter, no `sudo` field in a form body), its placeholder names an agent of
   this service (`access:no-principal`), that agent is listed in this node's `principals:`
   (`access:unknown-principal`), and the broker has grants to decide with
   (`access:not-configured`). These refusals come before the local rules and carry `access:` ids.
1. The local policy: the preset and any `rules:`, exactly as for every other forge service. A
   refusal here carries the preset's or the rule's own id, never an `access:` id. Grants never
   widen the preset.
2. The agent's grants, for the verb the request needs on the repository it names.

Nothing is read from the credential store until all of them allow. The allowed request goes out with the
agent's own credential when one is stored for it, and with the shared service credential otherwise.
The agent never sees either: it carries `stk:ref:<service>:v1:<principal>`.

## Verbs

`read` is the lowest. `comment` includes `read`. `propose` includes `comment`. `publish` and
`admin` include nothing, so a grant of `publish` does not let the agent read. A request that maps
to no verb (a `DELETE`, a path the broker does not recognise) is refused: it is never decided by
"the agent holds something on that repository".

A request that names no repository is decided by the agent's identity alone only when it is on an
explicit list: `GET` or `HEAD` of exactly `/user` or `/version` inside the API prefix. Everything
else without a repository is refused as `access:no-verb`, even when an operator rule allows it
locally, because it can read across repositories no grant names: a repository search, an
organisation's or a user's repositories, notifications, a repository by numeric id, a code search,
git's `info/refs` discovery.

## Resources

An exact `owner/repo` grant always matches, case-insensitively. `owner/*` matches every repository
of that owner except one the forge marks with the topic `agents-closed`; the broker reads that list
from the forge's repository search with the service's shared credential, through the same upstream
transport it forwards with. If the list cannot be read in full, every repository counts as closed
for that snapshot, so only exact grants pass: the reason is logged like a refresh failure, and
`stk doctor` says `wildcard grants paused: closed-repo list unavailable (<reason>)`.

**The shared credential must be able to see every repository of each governed owner.** The search
only returns what that credential can see, so a private repository marked `agents-closed` that it
cannot see is missing from the list and is never closed: an `owner/*` grant then reaches it with an
agent's own credential. With no shared credential stored, the list is never read and `owner/*`
grants stay paused; `stk doctor` says so on the service's credential line.

## The cache

One process holds one cache of the grants, refreshed from accounts with the `svc_` credential
(stored under the name `access`, sealed like any other) every `refresh` (default 60s), for the
principals the `access:` block lists (at most 200, one request). The credential is read from the
store at each refresh, so `stk connect access` takes effect without a restart.

- `stk serve` and `stk run` both build the cache when the policy has an `access:` block, and it
  lives exactly as long as the process: it stops when the process does, with no goroutine left.
- `stk run` loads the grants once (up to 15 seconds) before it starts the child, so the child's
  first request is decided by them. If that load fails it writes the reason to stderr and runs the
  child anyway; governed requests are refused as `access:not-loaded` until a refresh works.
  `stk serve` loads in the background.
- A refresh that fails keeps the last good snapshot. The failure is logged to the daemon's stderr
  (the first one, a different one, then at most once per ten refresh intervals), and a line says
  when refreshing works again. The credential is never in a log line.
- Grants older than `max_age` (default 15m) are stale: they still allow `read` and nothing else.
- `stk doctor` prints `access: policy version <N>, refreshed <age> ago`, or
  `access: not loaded (<reason>)`, asking the running daemon over its control socket
  (`access.status`, which returns the version, the time, the last error text and the closed-list
  error text, nothing else).

### What `stk reload` does

A reload (`stk reload` or SIGHUP) compares the new `access:` block with the one the running cache
was built for.

- Unchanged: the cache is kept as it is, with its grants and its refresh timer. No request is made.
- Changed (the accounts address, the principals, `refresh` or `max_age`): the old refresher is
  stopped, a new cache is built, loaded once (up to 15 seconds) and then swapped into the broker
  atomically. While it loads the old cache keeps deciding, but only for the principals both lists
  name: a principal removed from `principals:` is refused as `access:unknown-principal` once the
  reload reaches the access grants (a moment after the new policy is installed), before the new
  grants load, and a newly added one is refused the same way until the new cache is in. If that first load fails the new cache is swapped in anyway, with nothing loaded, and every
  request is refused as `access:not-loaded` until a refresh succeeds. The reload still succeeds,
  and its result (`stk reload`, `access_error` in `--json`) says
  `access grants did not load: <reason>`; the reason is logged to stderr once.
- Removed: the cache is dropped. A policy with a governed service and no `access:` block does not
  load in the first place.
- A change to the governed service itself (its host or credential) needs no replacement: the
  closed-repository read looks the service up in the policy in force on every refresh.

## Fail closed

| Rule id | Fires when |
|---|---|
| `access:not-configured` | the service is governed and the broker was built with no grants source. A node's own policy cannot reach it, because a governed service requires the `access:` block; it is the backstop for a broker embedded without one |
| `access:sudo` | the request asks Forgejo or Gitea to act as another user: a `Sudo` header, a `sudo` query parameter, or a `sudo` field in a form-encoded or multipart body (the key in any case, any value, empty included; a form body larger than the broker inspects is refused too); refused before the placeholder is read |
| `access:no-principal` | the placeholder names no agent (the plain `stk:ref:<service>:v1`), or is another service's (the reason says which) |
| `access:unknown-principal` | the agent is not listed in this node's `principals:`, or accounts does not know it |
| `access:not-loaded` | no grants have been loaded yet (starting up, accounts unreachable since the start, or a replaced cache whose first load failed) |
| `access:suspended` | accounts says the principal is suspended |
| `access:stale` | the grants are older than `max_age` and the request needs more than `read` |
| `access:no-verb` | the request names no repository verb and is not one of the identity reads (`GET`/`HEAD` of `/user` or `/version`) |
| `access:no-grant` | no unexpired grant gives the needed verb on the repository (an `owner/*` grant never gives a closed one) |

An allowed request records, as `access_rule`, `access:identity` (`GET /user` or `GET /version`,
which need only an active agent) or `access:<source>`, the source of the grant that allowed it (for
example `access:post:engineering`); its `rule` stays the local rule that allowed it. A request the
grants refuse records the `access:` id as `rule` (and as `access_rule`). A refusal decided before
the local rules (`access:sudo`, `access:no-principal`, `access:unknown-principal`,
`access:not-configured`) fills only `rule`, and an `access:sudo` row carries no principal, because
it is refused before the placeholder is read. Every refusal is a `403`, `text/plain`:

```
supertoolkit denied this request: rule access:no-grant (no grant gives propose on this repository). Nothing was sent.
```

The audit row for such a request carries the agent (`principal`) and the grants' version
(`policy_version`). It never carries a credential.

## Per-agent credentials

`stk connect <service> --principal <id>` and `stk handover open <service> --principal <id>` store
one agent's own credential in the slot `<service>@<principal>`. The broker reads that slot as it
is and never refreshes or exchanges it, so both commands accept only one plain token there and
refuse anything else (a refresh token beside it, OAuth or App fields, a value with whitespace).
`stk doctor`'s leak check reads every such slot and the accounts credential, beside each service's
own.

## The node fence

The broker serves every principal the `access:` block lists, and identifies an agent by the
placeholder it presents. **Until each agent runs as its own OS user, any agent on a node can claim
any principal configured on that node**: it can put another principal's placeholder in its request,
and the broker has nothing to tell it apart from the real one. Grants therefore bound what a
principal may do; they do not yet bind which agent may be that principal. List in a node's
`principals:` only agents that share the node's trust: that list is the fence.
