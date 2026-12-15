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
The shared credential is optional: on a service without one, an agent with no credential of its own
is refused as `access:no-credential` and nothing is sent.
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
git's `info/refs` discovery on a service without `git: true` ([Git over HTTPS](#git-over-https)).

## Resources

An exact `owner/repo` grant always matches, case-insensitively. `owner/*` matches every repository
of that owner except one the forge marks with the topic `agents-closed`; the broker reads that list
from the forge's repository search with the service's shared credential, through the same upstream
transport it forwards with. A stored shared credential is the only one used: if it cannot be read,
the list fails, and so does a store the broker cannot look in (only a missing file counts as no
shared credential). With no shared credential stored, the broker reads the list once with each agent
in `principals` that has a credential of its own and takes the union, so a repository closed to
any of them is closed; if any of those credentials or reads fails, the whole list fails. If the list cannot be read in full, every repository counts as closed
for that snapshot, so only exact grants pass: the reason is logged like a refresh failure, and
`stk doctor` says `wildcard grants paused: closed-repo list unavailable (<reason>)`.

**The credential that reads the list must be able to see every repository of each governed
owner.** The search only returns what that credential can see, so a private repository marked
`agents-closed` that it cannot see is missing from the list and is never closed: an `owner/*` grant
then reaches it with an agent's own credential. Read with each agent's own credential instead, the
union holds every closed repository some served agent can see, and an agent cannot reach one it
cannot see. With no shared credential and no agent's own stored, the list is never read and
`owner/*` grants stay paused; `stk doctor` says so on the service's credential line. With agents'
own credentials only, it says how many agents have one, and warns while any served agent has none:
that agent is refused on every request as `access:no-credential`.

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
| `access:no-credential` | the request is allowed, but the agent has no credential of its own and the service has no shared one; decided after the grants, never a `502` |
| `access:requests-off` | an access request reached the broker's own host (`stk.invalid`) and the `access:` block does not set `requests: true` |

An allowed request records, as `access_rule`, `access:identity` (`GET /user` or `GET /version`,
which need only an active agent) or `access:<source>`, the source of the grant that allowed it (for
example `access:post:engineering`); its `rule` stays the local rule that allowed it. A request the
grants refuse records the `access:` id as `rule` (and as `access_rule`). A refusal decided before
the local rules (`access:sudo`, `access:no-principal`, `access:unknown-principal`,
`access:not-configured`) fills only `rule`, and an `access:sudo` row carries no principal, because
it is refused before the placeholder is read. Every refusal is a `403`, `text/plain`:

```
supertoolkit denied this request: rule access:no-grant (no grant gives propose on acme/web; ask with stk access request). Nothing was sent.
```

An `access:no-grant` refusal also carries `X-Stk-Access-Request: system=<system>; resource=<owner/repo>; verb=<verb>`,
the verb the request needed on the repository it named, so an agent (or `stk access request`) knows
exactly what to ask for. No other refusal carries it.

The audit row for such a request carries the agent (`principal`) and the grants' version
(`policy_version`). It never carries a credential.

## Git over HTTPS

A governed forge service can also carry git's smart HTTP with `git: true`. Only a service with
`system: forge` may set it (any other fails to load), because the agent's grants decide every git
request. Git requests are the paths **outside** the service's `api_prefix`: `GET
<owner>/<repo>[.git]/info/refs?service=<svc>` (exactly one `service`) and `POST
<owner>/<repo>[.git]/<svc>`, where `<svc>` is `git-upload-pack` or `git-receive-pack`. A path
inside `api_prefix` is an API request whatever its shape, so with `api_prefix: /` nothing is git.
Any other path outside the prefix (git's dumb protocol, a nested path) is left to the local rules,
which refuse it.

**Verbs.** A fetch or clone (`git-upload-pack`) is `read`; a push (`git-receive-pack`, its
discovery and its `POST`) is `propose`: a push lands on a branch, never on `main`.

**The local rules.** A git request is not matched against path rules, which cover the API: it
passes the local policy under `builtin:git`, the rule the audit row records, and the grants decide
it. Three refusals still come first: a service with no rule set (`builtin:no-rule-set`, which a
loaded policy never produces), a method-override header (`builtin:method-override`), and a push on
a service whose preset cannot write (`builtin:git-push-preset`: a push needs preset
`pull-requests` or `maintain`; `read`, `issues` and `none` refuse it), because grants never widen
the preset.

**The credential.** Git sends no credential until the server asks, so a git request with no
`Authorization` header at all is answered `401` with a `Basic` challenge (recorded as
`access:no-principal`, nothing sent) and git asks its credential helper. The agent may present
its placeholder either as a header (`Authorization: Bearer stk:ref:<service>:v1:<principal>`) or
as the Basic password; the broker identifies the agent from it exactly as for an API request. An
allowed git request goes out with `Basic`, whatever scheme the API uses: the user is the agent's
forge account (`accounts.forge` in its grants), or `stk` when it has none or one that cannot stand
as a Basic user; the password is the agent's own credential, or the shared one. The forge
authenticates by the token. The audit row records `authorization: basic (git)`.

### The ref policy

A fetch's body is never read. A push's command list (the pkt-lines up to the first flush, at most
1 MiB) is read before anything is forwarded, and every ref is decided. What follows the flush is
forwarded unread: the pack, and any push options (`git push -o`), which the forge itself accepts
only from the repository's owners and admins. For an agent whose forge account is `<login>`:

1. `refs/tags/**` is refused (`access:git-tag`).
2. Anything else outside `refs/heads/`, or a name git itself would not accept, is refused
   (`access:git-ref`).
3. `refs/heads/<login>/**` may be created, updated, force-pushed and deleted. The login matches
   with ASCII case folding only. An agent with no usable account has no own namespace: none at
   all, `stk` or `card` (in any case), or one containing `/`, `:`, a space, an ASCII control
   character or DEL, or any Unicode control, format or space character.
4. `refs/heads/card/**` may be created and updated, never deleted (`access:git-delete`).
5. Any other branch is refused (`access:git-branch-name`); the reason says where the agent may
   push (`push to <login>/… or card/…`).
6. Every ref rules 3–4 allow is then read from the forge (`GET <api_prefix>/repos/<owner>/<repo>/
   branches/<name>`, with the agent's own Basic credential). A branch that exists needs the forge's
   `user_can_push` for that account (`access:git-protected`); `404` is a new branch; any other
   answer refuses (`access:git-forge-unreachable`). The forge is asked only when rules 1–5 refused
   no ref. Each read may take 30 seconds and all of one push's reads together 60; a read the
   deadline cuts off refuses as `access:git-forge-unreachable`. A credential that cannot be read
   for these reads is answered as for any request: `502`, `no credential for <service>`, nothing
   sent; an agent with no credential of its own on a service with no shared one has every ref
   refused as `access:no-credential`, for a push whose refs need no read (pins) too.
7. One refused ref refuses the whole push: nothing is forwarded.

**The bench ref set.** A service with `git_refs: bench` (beside `git: true`; any other value, or
`git_refs` without `git: true`, fails to load) also carries SuperBench's bookkeeping refs, for any
agent pushing through it. Two rules are decided before rules 1 and 5; every other ref is decided as
above:

- B1. `refs/heads/superbench/checkpoints/<id>`, where `<id>` is 32 lower-case hex digits, may be
  created and updated, never deleted (`access:git-delete`). Rule 6 applies to it.
- B2. `refs/tags/superbench/pins/<id>/<generation>/<member>`, where `<id>` and `<generation>` are
  32 lower-case hex digits and `<member>` is `[a-z0-9][a-z0-9_-]{0,63}`, may only be created (old
  all zeros, new not); an update or a delete is refused (`access:git-pin`, "a pin tag can only be
  created"). A pin is not read from the forge.

A ref of neither shape exactly (another tag, a pin missing its member, upper-case hex, a checkpoint
id that is not 32 hex digits) is decided by rules 1–5, so it is refused as `access:git-tag` or
`access:git-branch-name`. A create of a pin that already exists passes the broker and is refused by
the forge, which accepts a create only for a ref that does not exist. Without `git_refs` the ref
policy is exactly rules 1–7.

The command list is refused before any ref is decided when the broker cannot read it: a malformed
list, one with trailing bytes after an empty list (git's probe is a lone flush, which is forwarded),
a signed push or no body at all is refused as `access:git-ref`; a list longer than 1 MiB or with
more than 256 ref updates as `access:git-commands-too-long` (each allowed ref costs one forge read);
and a push body with any `Content-Encoding` as `access:git-encoding` (git does not encode
receive-pack bodies, and the broker cannot read an encoded list).

**Shared card branches.** The broker cannot tell a force-push from a fast-forward without the
objects, so it does not try. A force-push on a shared `card/**` branch, and a delete made by any
route other than this broker, is stopped by a forge branch protection on `card/**`, which the
workspace's forge sync keeps on each repository. The broker's part is rule 6: it refuses a push to
a branch the forge protects from that account.

**Without the workspace's forge sync, add that protection yourself** on each governed repository.
Without it, any agent holding `propose` on the repository can force-push a shared `card/**`
branch, and delete one by any route other than this broker. On Forgejo or Gitea:

```
POST /api/v1/repos/{owner}/{repo}/branch_protections
{"rule_name":"card/**","enable_push":true,"enable_push_whitelist":false}
```

Everyone with write access may still push to `card/**`; nobody may force-push or delete there.

### How a refusal reaches git

Refusals are answered in git's own protocol, so the agent sees the rule in git's output:

- A refused discovery (`GET …/info/refs?service=…`), whatever refused it (an `access:` id, a local
  rule, `builtin:git-push-preset`), is a `200` advertisement carrying an `ERR` line with the rule
  and its reason; git prints it as `remote error`.
- A push refused by the ref policy, or as `access:no-credential`, is a `200` report-status with one
  `ng` line per ref, naming each ref's rule (an allowed ref is reported `refused with the rest of
  this push`), on git's side band when the client asked for one.

The rest are a plain `403`, which git shows only as an HTTP error: a `POST` the local rules or the
grants refuse, and a command list the broker cannot read (`access:git-ref` for a malformed one,
`access:git-commands-too-long`, `access:git-encoding`). A refused push whose body is over 64 MiB
shows a transport error instead of the rule: the broker reads and discards at most 64 MiB of a
refused push before it answers. The audit row names the rule in every case.

A push decided ref by ref records `refs` in its audit row: each ref as `<ref> allow` or
`<ref> <rule id>`, and `rule` is the first refused ref's id. `stk audit` shows them on a `refs:`
line.

| Rule id | Fires when |
|---|---|
| `builtin:git` | (allowed) a git request passed the local policy; the grants decide it |
| `builtin:git-push-preset` | a push on a service whose preset is not `pull-requests` or `maintain` |
| `access:git-tag` | the push updates a tag |
| `access:git-ref` | a ref outside `refs/heads/` or one git would refuse; or a command list the broker cannot read |
| `access:git-branch-name` | a branch outside `<login>/**` and `card/**` |
| `access:git-delete` | the push deletes a `card/**` branch, or a checkpoint branch under `git_refs: bench` |
| `access:git-pin` | under `git_refs: bench`, the push updates or deletes a pin tag |
| `access:git-protected` | the branch exists and the forge does not let this account push to it |
| `access:git-forge-unreachable` | the forge could not say whether the branch is protected |
| `access:git-commands-too-long` | the command list is over 1 MiB or updates more than 256 refs |
| `access:git-encoding` | the push body is content-encoded |

## Access requests

An agent that lacks a grant can ask for it, with `stk access request --resource <owner/repo>
--verb <v> --reason <text> --card <ref> --for <N>h` (and read the outcome later with
`stk access status <acr_id>`; the docs site page "Access grants from accounts" has every flag,
output line and exit code). Accounts owns the request (its record, deduplication,
the decision and the grant it writes); the broker is only the agent's way in, because the agent
holds no accounts credential and the broker already knows which agent is asking.

With `requests: true` in the `access:` block, the broker answers `stk.invalid` itself: a CONNECT to
it is intercepted with the broker's CA and never dialled or resolved. The name matches in any case and with a trailing dot (`STK.INVALID`, `stk.invalid.`), so no spelling of it reaches the tunnel path. It serves two routes:

- `POST /v1/access/requests`: the body is treaty's `CreateAccessRequest`. The broker replaces
  `principal` with the agent its placeholder names and forwards it to accounts'
  `POST /api/access/requests` with the stored `access` credential, read at that call.
- `GET /v1/access/requests/{acr_id}`: forwarded to `GET /api/access/requests/{acr_id}?principal=<agent>`;
  accounts answers `404` for a request the agent did not make.

The agent is named only by the `Authorization` placeholder of the governed service
(`stk:ref:<service>:v1:<principal>`). Before anything reaches accounts, a missing, plain or
other-service placeholder is refused as `access:no-principal`, a principal outside `principals:`
as `access:unknown-principal`, and a node without `requests: true` as `access:requests-off`. Any
other path or method is a `404`. Accounts' answer comes back as it was sent, status, body and `Content-Type`; a
transport failure or an answer that is not an access request for that agent is a `502`.

When a read returns `approved` and the grants in force do not yet hold the approval's grant
(`grant:<id>`), the broker asks the grants refresher for a load now, beside its schedule. It asks
at most once per 10 seconds, and not at all while the last load is younger than that: a burst of
approved reads costs accounts at most one extra load, and the regular `refresh` picks up the
rest. The forge's own teams follow on accounts' side, within the forge sync's interval.

Each call writes one audit row: capability `(access request)`, the agent, `request_id` when accounts
named one, and the outcome (`201 pending`, `404 not_found`, `403 denied: access:requests-off`).
The agent's reason is never written.

Without an `access:` block nothing about `stk.invalid` changes: it is any other host outside
policy.

### The command

`stk access` holds no credential and talks only to the broker: it finds the agent's placeholder in
its environment (exactly one principal across every `stk:ref:<service>:v1:prn_…` value, or exit 2),
reaches `stk.invalid` through `HTTPS_PROXY` (never directly: no proxy is exit 2) and trusts the CA
from `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE` or `NODE_EXTRA_CA_CERTS`. The
`requestKey` is `cli-` and the first 32 hex digits of SHA-256 over the principal, system, the
resource lowercased (the body keeps the agent's spelling; accounts compares repositories in lower
case), the sorted verbs and the card, joined with NUL, so running the same command twice is one
request (accounts answers the open one) and a different wording of the reason or duration does not
make a second. `publish` and `admin` on `forge` or `github` are never granted, so the command
refuses them (exit 2) before asking. An answer whose status is not one of the five is an error
(exit 2), and an approval with no grant expiry prints no `until`. Exit codes: 0 approved or already granted, 3 pending, 4 denied, expired or refused (a
request's status, or a `403`, `409`, `422` or `429` refusal from the broker or accounts), 2 usage,
environment or transport (including `400`, `404` and `5xx`). `--wait` polls every 5 seconds until
the request is no longer pending or `--timeout` (default 10 minutes) passes.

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
