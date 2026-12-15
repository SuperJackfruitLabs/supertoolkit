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
  requests: true   # optional, default false: agents may ask for access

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
- `requests: true` lets this node's agents ask accounts for access through the
  broker ([Asking for access](#asking-for-access)). Off unless set.
- The service leaves out `repositories`: grants name them.

Without an `access:` block the policy behaves exactly as it did.

Store the credential accounts issued for this node (`svc_…:<secret>`) once,
read from stdin like any other credential:

```sh
stk connect access
```

It is sealed in the store, read again at each refresh, and never printed.

Store the governed service's shared credential too (`stk connect forge`), or
give every agent its own (below). The shared credential reads the forge's list
of repositories marked `agents-closed` (if it is stored but cannot be read, the
list fails), so **it must be able to see every repository of each governed
owner**: a private closed repository it cannot see is missing from the list
and is never closed. Without one, the list is read with each agent's own
credential and the results are joined; one failing read fails the list. With
neither, the list is never read and every `owner/*` grant stays paused;
`stk doctor` says so. On a service with no shared credential, an agent with no
credential of its own is refused as `access:no-credential`, and `stk doctor`
warns while any listed agent has none.

To give one agent its own credential on the governed service, instead of the
shared one:

```sh
stk connect forge --principal prn_0123456789abcdef0123
```

That slot holds one plain token (the agent's own access token), read as it is:
`stk connect` and `stk handover open` refuse anything else there, such as a
refresh token or App fields, because the broker never refreshes or exchanges
it.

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

`stk run` loads the grants before it starts the agent (up to 15 seconds), so
the agent's first request is decided by them. If they do not load, it says why
on stderr and starts the agent anyway; requests to the governed service are
then refused as `access:not-loaded` until a refresh works.

## How a request is decided

1. The request must not ask the forge to act as another user (no `Sudo`
   header, no `sudo` query parameter, no `sudo` field in a form body), and its
   placeholder must name an
   agent of this service that the `access:` block lists. These refusals
   (`access:sudo`, `access:no-principal`, `access:unknown-principal`,
   `access:not-configured`) come before the local rules.
2. The preset and `rules:` decide, as for every forge service. A refusal here
   carries the preset's or the rule's own id.
3. The agent's grants decide: the verb the request needs, on the repository it
   names. Verbs nest: `propose` includes `comment`, which includes `read`;
   `publish` and `admin` include nothing. An exact `owner/repo` grant always
   matches; `owner/*` matches every repository of the owner except those the
   forge marks with the topic `agents-closed`, and if that list cannot be read
   every repository counts as closed, so only exact grants pass.
   A request that names no repository passes on the agent's identity only when
   it is `GET` or `HEAD` of `/user` or `/version`; any other (a repository
   search, an organisation's repositories, notifications) is refused as
   `access:no-verb`, even when a local rule allows it.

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
sent to the provider (most git refusals are answered in git's protocol instead;
see [What git shows](#what-git-shows)):

```
supertoolkit denied this request: rule access:no-grant (no grant gives propose on acme/web; ask with stk access request). Nothing was sent.
```

An `access:no-grant` refusal also carries the header
`X-Stk-Access-Request: system=forge; resource=acme/web; verb=propose`: what to
ask for, in the words `stk access request` takes.

| Rule | When |
|---|---|
| `access:not-configured` | the broker has no grants to decide a governed service with |
| `access:sudo` | the request asks the forge to act as another user: a `Sudo` header, a `sudo` query parameter or a `sudo` form field, in any case |
| `access:no-principal` | the placeholder names no agent, or is another service's |
| `access:unknown-principal` | the agent is not in this node's `principals`, or accounts does not know it |
| `access:not-loaded` | no grants have loaded yet |
| `access:suspended` | accounts says the agent is suspended |
| `access:stale` | the grants are older than `max_age` and the request needs more than `read` |
| `access:no-verb` | the request names no repository verb, such as a `DELETE` or a repository search |
| `access:no-grant` | no unexpired grant gives the verb on that repository |
| `access:no-credential` | the agent has no credential of its own and the service has no shared one |
| `access:git-tag` | a push updates a tag |
| `access:git-ref` | a pushed ref outside `refs/heads/` or one git would refuse, or a push command list the broker cannot read |
| `access:git-branch-name` | a pushed branch outside the agent's `<login>/**` and `card/**` |
| `access:git-delete` | a push deletes a `card/**` branch, or a checkpoint branch under `git_refs: bench` |
| `access:git-pin` | under `git_refs: bench`, a push updates or deletes a pin tag |
| `access:git-protected` | a pushed branch exists and the forge does not let the agent's account push to it |
| `access:git-forge-unreachable` | the forge could not say whether a pushed branch is protected |
| `access:git-commands-too-long` | a push's command list is over 1 MiB or updates more than 256 refs |
| `access:git-encoding` | a push body is content-encoded |
| `access:requests-off` | an agent asked for access and this node's `access:` block does not set `requests: true` |

An allowed request records, as its access rule, `access:identity` (`GET /user`
or `GET /version`) or `access:` followed by the source of the grant that allowed
it; its rule stays the local rule that allowed it.

## What the audit row carries

`stk audit` and `stk audit --json` show, for a governed service, the agent
(`principal`), the version of the grants that decided the request
(`policy_version`) and the grants' decision (`access_rule`, shown as `access:`
in the text view), beside the usual rule: for an allowed request that is the
local rule that allowed it, for a refused one the rule that refused it. A
refusal decided before the local rules (`access:sudo`, `access:no-principal`,
`access:unknown-principal`, `access:not-configured`) fills only the rule, and
an `access:sudo` row names no agent. They never show a credential, the
accounts credential included.

A git push decided ref by ref also carries `refs`: each ref with its
decision, `<ref> allow` or `<ref> <rule id>` (a `refs:` line in the text
view); its rule is the first refused ref's.

An access request's row has the capability `(access request)`, the agent,
the request's id (`request_id`) when accounts named one, and the outcome, such
as `201 pending` or `409 already_granted`. It never carries the reason the
agent gave.

## Git over HTTPS

Add `git: true` to the governed service and it also carries git: clone,
fetch and push go through the broker, decided by the same grants, with the
agent's own forge credential injected.

```yaml
services:
  forge:
    kind: forge
    provider: forgejo
    host: forge.example.test
    system: forge
    git: true
    preset: pull-requests   # a push needs pull-requests or maintain
    env_var: FORGEJO_TOKEN
```

- `git: true` needs `system: forge`; any other service with it fails to load.
- Git requests are the smart-HTTP paths **outside** `api_prefix`
  (`<owner>/<repo>[.git]/info/refs?service=…`, `…/git-upload-pack`,
  `…/git-receive-pack`). Anything under `api_prefix` stays an API request.
- A fetch or clone is `read`; a push is `propose`.
- A push also needs preset `pull-requests` or `maintain`; under `read`,
  `issues` or `none` it is refused as `builtin:git-push-preset`. An allowed git
  request is recorded under the local rule `builtin:git`.

### Point git at the broker

Under `stk run --principal`, git needs the placeholder as a header, the
broker's CA and the proxy:

```sh
stk run --principal prn_0123456789abcdef0123 -- sh -c '
  git -c http.extraHeader="Authorization: Bearer $FORGEJO_TOKEN" \
      -c http.sslCAInfo="$SSL_CERT_FILE" \
      -c http.proxy="$HTTPS_PROXY" \
      clone https://forge.example.test/acme/widgets.git'
```

With a fixed proxy, take the same three values from `stk env --principal`.
The placeholder can also be given as the password to git's credential helper:
a git request with no credential at all is answered `401` with a `Basic`
challenge, so git asks for one. Whatever git sends, the forge gets `Basic`
with the agent's forge account as the user (`stk` when it has none) and its
own credential as the password.

### What a push may touch

The broker reads a push's command list before anything reaches the forge
(a fetch's body is never read) and decides every ref, for an agent whose
forge account is `<login>`. What follows the command list is forwarded unread:
the pack, and any push options (`git push -o`), which the forge accepts only
from the repository's owners and admins.

1. Tags are refused (`access:git-tag`).
2. Anything outside `refs/heads/`, or a name git would not accept, is refused
   (`access:git-ref`).
3. `<login>/**` branches may be created, updated, force-pushed and deleted.
   An agent with no usable account has none: no account, `stk` or `card`, or
   one containing `/`, `:`, a space, an ASCII control character or DEL, or any
   Unicode control, format or space character.
4. `card/**` branches may be created and updated, not deleted
   (`access:git-delete`).
5. Any other branch is refused (`access:git-branch-name`), with the reason
   `push to <login>/… or card/…`.
6. A branch allowed above that already exists needs the forge to let the
   agent's account push to it (`access:git-protected`). If the forge cannot
   say (an error, or no answer within 30 seconds for one read or 60 for all of
   a push's reads), the push is refused (`access:git-forge-unreachable`). A
   credential that cannot be read for these reads gets `502 no credential`,
   as any request would; an agent with no credential at all (no own, no shared)
   has the push refused as `access:no-credential`.
7. One refused ref refuses the whole push. Nothing is forwarded.

A service that serves SuperBench workspaces sets `git_refs: bench` beside
`git: true` (any other value, or `git_refs` without `git: true`, fails to
load). Any agent pushing through it may then also, before rules 1 and 5:

- create and update `superbench/checkpoints/<id>` (`<id>` is 32 lower-case hex
  digits), never delete it (`access:git-delete`); rule 6 applies;
- create the tag `superbench/pins/<id>/<generation>/<member>` (both ids 32
  lower-case hex digits, `<member>` matching `[a-z0-9][a-z0-9_-]{0,63}`), and
  nothing else: an update or delete of a pin is refused (`access:git-pin`).

Any other tag, or a ref of the wrong shape, is decided by rules 1–5 as before.
A create of a pin that already exists is refused by the forge.

A push may update at most 256 refs and its command list may be at most
1 MiB (`access:git-commands-too-long`). A command list the broker cannot read
is refused as `access:git-ref`, and a content-encoded push body as
`access:git-encoding`.

The broker does not tell a force-push from a fast-forward. A force-push on a
shared `card/**` branch, and a delete made by any route other than this
broker, is stopped by a forge branch protection on `card/**`, which the
workspace's forge sync keeps on each repository.

**Without the workspace's forge sync, add that protection yourself** on each
governed repository; without it, any agent holding `propose` can force-push or
delete a shared `card/**` branch. On Forgejo or Gitea:

```
POST /api/v1/repos/{owner}/{repo}/branch_protections
{"rule_name":"card/**","enable_push":true,"enable_push_whitelist":false}
```

Everyone with write access may still push there; nobody may force-push or
delete.

### What git shows

Most refusals come back in git's own protocol, so the rule is in git's output: a
refused clone, fetch or push discovery prints `remote error: <rule>: <reason>`,
and a push refused ref by ref prints each ref as rejected with its rule. Two
kinds stay a plain `403`, which git reports only as an HTTP error: a refused
`POST` (the local rules or the grants refused it after discovery passed) and a
command list refused before any ref is decided (`access:git-ref`,
`access:git-commands-too-long`, `access:git-encoding`). A refused push over
64 MiB shows a transport error instead: the broker reads at most 64 MiB of a
refused push before it answers. `stk audit` names the rule every time, and a
push's row lists each ref with its decision (`refs`).

## Asking for access

An agent refused with `access:no-grant` can ask for the access its card needs,
from inside the environment `stk run --principal` (or `stk env --principal`)
gave it:

```sh
stk access request --resource acme/web --verb propose \
  --reason "the card needs a pull request" --card <card link> --for 24h
```

| Flag | |
|---|---|
| `--resource <owner/repo>` | one repository; a wildcard is never requestable |
| `--verb <v>` | `read`, `comment`, `propose`, `publish` or `admin`; repeat for more than one. `publish` and `admin` are never granted on `forge` or `github`, so the command refuses them there (exit 2) before asking |
| `--reason <text>` | why the card needs it, for the person who decides (at most 500 characters) |
| `--card <ref>` | the card the access is for |
| `--for <N>h` | how long, in whole hours, 1h to 720h; accounts caps it, and the grant runs from the decision |
| `--system <name>` | the outside system, `forge` unless set |
| `--wait` | ask again every 5 seconds until someone decides, or `--timeout` (default `10m`) passes |
| `--json` | print accounts' answer as it came instead of the line |

It prints one line:

- `pending acr_… — a person must decide by <time>; nothing has changed yet` (exit 3)
- `approved acr_… — <verbs> on <resource> until <time>; this broker applies it within a minute, the forge within five` (exit 0; with no `until` when the grant has no expiry)
- `already granted (<source>, until <time>)`, or `no expiry` (exit 0)
- `denied acr_… by <name>`, `expired acr_… — nobody decided; ask again only if the card still needs it`, or `refused acr_… — <why>` (exit 4)

A refusal by the broker (such as `access:requests-off`) or by accounts (such as
`too_many_pending`) is printed on stderr with exit 4; a usage error, no
placeholder, or a broker that cannot be reached is exit 2. Asking again for the
same thing on the same card is the same request: the command derives its
`requestKey` from the agent, system, repository (in any case), verbs and card, so a retry
returns the open request instead of making a second one.

```sh
stk access status acr_0123456789abcdef [--json]
```

reads what became of a request, with the same lines and exit codes.

The command finds the agent in the environment: the one per-agent placeholder
(`stk:ref:<service>:v1:prn_…`) among its variables. With none it exits 2
saying `no per-agent placeholder in the environment; load the broker settings
first`; with placeholders for two different agents it exits 2 too. It reaches
the broker through `HTTPS_PROXY` and trusts the broker's CA from
`SSL_CERT_FILE` (or `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`,
`NODE_EXTRA_CA_CERTS`), the variables the broker sets; without `HTTPS_PROXY` it
fails rather than going direct. It holds no credential.

### What the broker does with it

With `requests: true`, the broker answers one host itself, `stk.invalid`, for
the agents it serves. Nothing sent there leaves the node except to accounts,
and the name never resolves:

| Route | |
|---|---|
| `POST https://stk.invalid/v1/access/requests` | ask for access; the body is accounts' request (`requestKey`, `system`, `resource`, `verbs`, `reason`, `card`, `durationHours`) |
| `GET https://stk.invalid/v1/access/requests/{acr_id}` | read one of this agent's requests |

The agent is named only by the placeholder in its `Authorization` header, the
one `stk run --principal` gives for the governed service; a `principal` in the
body is replaced by it. The broker forwards the request to accounts with the
stored `access` credential and passes accounts' answer back as it came, status
and body: a request for another agent's id is accounts' `404`. A placeholder
that names no agent is refused as `access:no-principal`, one for an agent not
in `principals` as `access:unknown-principal`, before anything reaches
accounts. Any other path or method on `stk.invalid` is a `404`. When a read
finds the request `approved` and its grant is not loaded yet, the broker
reloads the grants then rather than at the next `refresh`, at most once per
10 seconds; within that, the regular `refresh` picks it up.

Without an `access:` block, `stk.invalid` is any other host outside policy, as
before.

## Change it while it runs

`stk reload` (or `SIGHUP`) re-reads the policy file. If the `access:` block is
the same, the running grants are kept untouched. If it changed (the address,
the principals, `refresh` or `max_age`), the refresher is replaced: the new one
loads the grants once and is swapped in. While it loads, the old grants decide
only for agents both lists name: an agent removed from `principals` is refused
once the reload reaches the access grants (a moment after the new policy is
installed), before the new grants load, and a newly added one until the new
grants are in. If that load fails
every request is refused as `access:not-loaded` until a refresh works.
`stk reload` reports `access block changed`. When that load fails the reload still succeeds and also reports
`access grants did not load: <reason>` (`access_error` in `--json`).

## Check it

```sh
stk doctor
```

prints `access: policy version 7, refreshed 12s ago`, or `access: not loaded
(<reason>)` when the running `stk serve` has none, and nothing else about the
credential. When the grants loaded but the `agents-closed` list did not, the
line ends `wildcard grants paused: closed-repo list unavailable (<reason>)`.

## The node fence

The broker identifies an agent by the placeholder it presents. Until each agent
runs as its own OS user, any agent on a node can claim any principal configured
on that node. Grants bound what a principal may do, not which agent may be it,
so list in a node's `principals` only agents that share its trust.
