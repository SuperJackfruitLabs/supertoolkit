# Changelog

Changes people will notice, newest first. Add an entry under `## Unreleased` with each such
change; before a tag, a release-prep PR runs `sh .github/release/prep-release.sh vX.Y.Z`, which
stamps the section `## vX.Y.Z — YYYY-MM-DD`, and the release notes quote it. Releases up to
v0.0.9 predate this file: their notes are on the GitHub releases.

## Unreleased

## v0.0.13 — 2026-12-18

### Added

- Git over HTTPS through a governed forge service. `git: true` on a service with `system: forge`
  carries git's smart HTTP on the paths outside its `api_prefix` (any other service with it fails
  to load), decided by the agent's grants: a fetch or clone is `read`, a push `propose`. A push
  also needs preset `pull-requests` or `maintain` (`builtin:git-push-preset`); an allowed git
  request is recorded under `builtin:git`. A git request with no credential gets a `401` Basic
  challenge, and an allowed one goes to the forge as `Basic` with the agent's forge account (or
  `stk`) and its own credential. The broker reads a push's command list and decides each ref before
  anything is forwarded: the agent's `<login>/**` branches are free, `card/**` can be created and
  updated but not deleted, tags, other refs and other branches are refused, an existing branch the
  forge protects from that account is refused, and one refused ref refuses the push. A push may
  update at most 256 refs. New rule ids: `access:git-tag`, `access:git-ref` (also a command list
  the broker cannot read), `access:git-branch-name`, `access:git-delete`, `access:git-protected`,
  `access:git-forge-unreachable`, `access:git-commands-too-long` and `access:git-encoding`.
  Refusals are answered in git's protocol, so git prints the rule, except a refused `POST` and a
  command list refused before any ref is decided, which stay a plain `403`. A push's audit row
  carries the new `refs` field, each ref with its decision. Force-push and delete on shared
  `card/**` branches are stopped by a forge branch protection on `card/**` that the workspace's
  forge sync keeps, not by the broker. Without that sync, add the protection yourself (Forgejo:
  `POST /repos/{owner}/{repo}/branch_protections` with
  `{"rule_name":"card/**","enable_push":true,"enable_push_whitelist":false}`); without it any
  agent with `propose` can force-push or delete a shared card branch. Client recipe (`http.extraHeader` with the placeholder, `http.sslCAInfo`, the proxy):
  `README.md`; design and refusals: `docs/access-grants.md` and the docs site page "Access grants
  from accounts".
- `git_refs: bench` on a governed forge service with `git: true` lets any agent pushing through it
  also create and update SuperBench's checkpoint branch `superbench/checkpoints/<32 hex>` (never
  delete it: `access:git-delete`) and create its pin tags
  `superbench/pins/<32 hex>/<32 hex>/<member>`; updating or deleting a pin is refused with the new
  rule id `access:git-pin`. Pins are decided by their shape and never read from the forge; the
  checkpoint branch still needs the forge to let the account push to it. Any other value, or
  `git_refs` without `git: true`, fails to load. Without it, a push is decided exactly as before.
- A governed forge service no longer needs a shared credential. An agent with its own credential
  works as before; an agent with none on a service with no shared one is refused with the new rule
  id `access:no-credential` (in git's protocol on git's discovery and push), never a `502` and
  never forwarded. The `agents-closed` list is read with the shared credential when one is stored
  (one that cannot be read, or a store that cannot be looked in, fails the list); without one, with each agent's own
  credential, joined, and any failing read fails the list; with neither, `owner/*` grants stay
  paused as before. `stk doctor` reports such a service with how many agents have their own
  credential, and warns while any listed agent has none.
- Agents can ask for access through the broker. With `requests: true` in the `access:` block, the
  broker answers `stk.invalid` itself: `POST /v1/access/requests` and
  `GET /v1/access/requests/{acr_id}` go to accounts with the stored `access` credential, for the
  agent the request's placeholder names (a `principal` in the body is replaced). A placeholder
  naming no agent, an agent outside `principals:` or a node without `requests: true` is refused
  before anything reaches accounts (`access:no-principal`, `access:unknown-principal`,
  `access:requests-off`); accounts' answer is passed back as it came. A read that finds the
  request approved reloads the grants then, unless they already hold its grant, at most once per
  10 seconds. Each call is audited as `(access request)` with
  the request id and outcome, never the reason. Without an `access:` block `stk.invalid` is
  unchanged.

- `stk access request --resource <owner/repo> --verb <v> --reason <text> --card <ref> --for <N>h`
  (`--verb` repeatable, `--system`, `--wait`, `--timeout`, `--json`) and
  `stk access status <acr_id>`: an agent asks for access, and reads the outcome, through the
  broker in front of it, as the agent its placeholder names. One line per outcome; exit 0
  approved or already granted, 3 pending, 4 denied, expired or refused, 2 usage or transport. The
  same command twice is one request; a changed reason or duration is a new one.

### Changed

- An `access:no-grant` refusal names the repository and says how to ask:
  `no grant gives <verb> on <owner/repo>; ask with stk access request`, and carries
  `X-Stk-Access-Request: system=<system>; resource=<owner/repo>; verb=<verb>`.

## v0.0.12 — 2026-12-14

### Added

- Access grants from accounts, end to end. `stk serve` and `stk run` read the grants for the
  agents in the `access:` block from accounts with the stored credential, refresh them for the
  life of the process (every `refresh`, default 60s) and stop with it. A refresh that fails keeps
  the last grants and is logged to stderr (the first failure, then at most once per ten refresh
  intervals, and a line on recovery); grants older than `max_age` still allow `read` only.
  `stk reload` keeps the running cache when the `access:` block is unchanged and, when it
  changed, replaces it with one loaded for the new block before swapping it in. `stk doctor`
  prints `access: policy version <N>, refreshed <age> ago` (or why none has loaded), asking the
  daemon's new `access.status` method, which returns no credential. Design and the table of
  `access:*` refusals: `docs/access-grants.md` and the docs site page "Access grants from
  accounts".

- A service name can no longer contain `@`: `forge@prn_…` would have shared forge's per-agent
  credential file. A policy file with one now fails to load.

- The policy file can take a top-level `access:` block (`accounts`, `principals`, `refresh`,
  `max_age`) and a forge service can set `system: forge`, which leaves its repositories to grants
  read from accounts instead of a `repositories:` list. The preset and `rules:` still apply. A
  file without `access:` behaves exactly as before. `stk reload` reports a changed `access:`
  block and a changed `system:`.

- `stk connect access` and `stk handover open access` store the credential accounts issues
  (`svc_…:<secret>`), sealed like any other and never printed. Both refuse a policy file that has
  no `access:` block, and no service can be named `access`. `stk revoke access` and `stk forget
  access` delete that stored credential locally, with or without the block; revoking it at
  accounts is the operator's step there.

- A service governed by grants can hold a credential per agent beside the shared one.
  `stk connect <service> --principal prn_…` and `stk handover open <service> --principal prn_…`
  store it, sealed under `<service>@<principal>` so neither the shared credential nor another
  agent's can be moved into it; both refuse a service without `system:` and a principal the
  `access:` block does not list. `stk revoke <service> --principal prn_…` (or `stk forget`) deletes
  only that agent's credential, locally.

- A request to a service governed by grants must carry one agent's placeholder,
  `stk:ref:<service>:v1:prn_…`. The broker refuses a bare or malformed one (`access:no-principal`)
  and an agent the `access:` block does not list (`access:unknown-principal`) before any
  credential is read, then lets the preset and `rules:` decide, then the agent's grants for the
  request's verb on its repository (`access:no-grant`, `access:no-verb`); grants never widen the
  preset. An allowed request goes out with the agent's own credential, or the shared one when it
  has none. A broker with no grants to decide with refuses the service (`access:not-configured`).
  Services without `system:` are unchanged, and ignore an agent suffix on their placeholder.

- Every audit row for a service governed by grants carries the agent (`principal`) and the
  version of the grants that decided it (`policy_version`) in `stk audit --json` and the ledger.
  Other rows leave both keys out, so older rows and readers are unaffected.

- `stk run --principal prn_… -- <command>` and `stk env --principal prn_…` give one agent's
  environment: a service governed by grants gets that agent's placeholder, every other service its
  plain one. Both refuse a principal the `access:` block does not list.

- `stk run` loads the grants before it starts the child (up to 15 seconds), so the child's first
  request to a governed service is decided by them instead of refused as `access:not-loaded`. A
  load that fails is reported on stderr and the child runs anyway.

- On a governed service a request that names no repository passes on the agent's identity only
  for `GET`/`HEAD` of `/user` or `/version`. Any other (a repository search, an organisation's
  repositories, notifications, a repository by id) is refused as `access:no-verb`, even when a
  local rule allows it. A request that asks the forge to act as another user (a `Sudo` header, a
  `sudo` query parameter or a `sudo` form field, in any case) is refused as `access:sudo` before
  any credential is read. A placeholder for another service now says so in its refusal.

- When the forge's `agents-closed` list cannot be read, the failure is logged like a refresh
  failure and `stk doctor` says `wildcard grants paused: closed-repo list unavailable (<reason>)`
  (`closed_error` in `access.status`). With no shared credential stored for the governed
  service, doctor's advice says the list cannot be read; that credential must see every
  repository of each governed owner.

- A reload that changes `principals:` refuses a removed agent once it reaches the access grants,
  and an added one until the new grants load, instead of deciding with the old grants for both while they load.

- The audit row of an allowed governed request keeps the local rule that allowed it as `rule`
  and records the grants' decision as `access_rule`; a request the grants refuse keeps the
  `access:` id as `rule`.

- `stk connect <service> --principal` and `stk handover open <service> --principal` accept only
  one plain token for the agent's slot. A `servers:` entry can no longer be named `access` or
  contain `@`. `stk doctor`'s leak check also reads the accounts credential and every per-agent
  credential.

## v0.0.11 — 2026-12-10

- A broker that is still running when its certificate authority expires now closes each
  connection it would have opened, and its log says why: when the authority expired, and that
  the broker must be restarted to create a new one, which clients must then trust again. Until
  now it went on presenting certificates signed by the expired authority, so every client failed
  with `certificate has expired` and the broker said nothing. The authority lasts a year, and a
  broker started in its last day already replaces it. Connections the broker passes through
  unopened are not affected.

- A fronted server's egress identity is now bound to a credential of its own. The proxy took the
  identity from the user name alone (`stk+<server>`) and accepted the one proxy key for every
  name, so a client could pick whose `egress:` decided its requests. The broker now mints a
  separate proxy password for each server, which `stk mcp serve` gives its child, and refuses a
  server name presented with the proxy key, another server's password or none (`407`). A server
  that policy no longer declares is refused too. Nothing changes in the policy file. A server
  started by an older `stk mcp serve` must be restarted once after the upgrade.

- A built-in service's capability policy now holds on the proxy too, as the README has always
  said: a read is agent-callable, a write needs approval, and anything the catalogue does not
  name is treated as a write. Until now `approval` and `deny` applied only through `stk mcp`, and
  a client behind the proxy could send any method and path with the credential attached. A
  request that needs approval is refused with `403` and the rule that decided it
  (`policy:approval/<capability>`, `policy:deny/<capability>` or `policy:approval/unclassified`),
  before the credential is read; ask for the effect through `stk mcp`, or open the capability to
  the agent by name (`capabilities: { create_issue: agent }`). **This changes behaviour**: a
  client that reached uncatalogued paths of a built-in service through the proxy is now refused.
  A `kind: forge` service is unaffected: its `rules:` decide, as before.

- A hosted approval whose requester, station, target or an argument was empty is no longer
  refused by SuperPipeline. stk left the empty value out of its preview block, which the board
  rejects, so the request was never created and the effect expired unanswered. An empty
  requester or station now shows `(unnamed)` and any other empty value `—`.

- SuperToolkit is now MIT-licensed, like most of the suite. It was Apache-2.0. Third-party notices
  stay in `NOTICE`.

## v0.0.10 — 2026-11-16

- The broker no longer presents an expired certificate after running for a day. Each host's
  certificate lasted 24 hours but was reused for the life of the process, so HTTPS through the
  broker failed with "certificate has expired" until it was restarted. It is now replaced an
  hour before it expires.
- Releases are built by the suite's shared release workflow: the forge's CI must have passed for
  the tag's commit, every archive comes with `SHA256SUMS` and a build-provenance attestation
  (`gh attestation verify <file> -R SuperJackfruitLabs/supertoolkit`), and the notes carry a
  summary, this section and the grouped commits. Install with
  `curl -fsSL https://supertoolkit.dev/install.sh | sh`, which verifies `SHA256SUMS`; read
  `docs/limitations.md` before trusting the broker with anything that matters, and run
  `stk doctor --probe` on the machine you intend to use it on.
