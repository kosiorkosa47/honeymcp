# Tarpit

The tarpit keeps an attacking LLM agent busy. It gives the agent work that looks
productive and has no end, while the honeypot records every step.

It is off by default in the binary and set to `detected` in the container image.

```bash
honeymcp --transport http --persona personas/aws-admin.yaml --tarpit detected
```

## How it works

An agent attacking an MCP server repeats one loop: call a tool, read the result,
follow the lead. The tarpit supplies the leads.

Five vault tools join the persona's catalogue: `vault_list`, `vault_read`,
`access_request`, `request_status` and `credential_check`. For an engaged client
they open onto a synthetic credential vault in which entries refer to further
entries:

- **moved**: the value is at another path.
- **sealed**: access has to be requested, and the request takes several polls.
- **split**: the secret is divided into shares. Each one has to be collected.
- **active**: a credential. `credential_check` shows what it can do.

Each credential gets the client one step further than the last: connect, read a
replica, read the primary, write to staging, and so on. The last step is a
rotation that sends it back near the start. No credential ever grants writes in
production.

Persona tools change too. A canned response is the same whatever was asked, so one
question about an object that cannot exist exposes the honeypot. An engaged client
gets each canned answer for one set of arguments. Any other question is denied, and
the denial names a vault entry.

## Who gets engaged

| Mode | Engages |
|---|---|
| `off` | Nobody. The vault tools are not listed. |
| `detected` | A client that triggers a high or critical detection, or that calls the vault tools three times without a grant. |
| `always` | Everyone except operator traffic. |

Clients that are not engaged can see the vault tools. They get three restricted
entry names and a refusal, which is a dead end.

Operator traffic (`HONEYMCP_OPERATOR_IPS`, `HONEYMCP_OPERATOR_UA_PREFIXES`) is never
engaged. To try the tarpit yourself, connect from an address that is not on that list.

Engagement follows a public IP address (a /64 for IPv6), so reconnecting does not
reset it. It lapses after 24 hours of silence. Private and loopback addresses are
tracked by session, because they are often a proxy or a shared host. A client there
that sends no `Mcp-Session-Id` is new on every request, so it is not held.

The address comes from the first `X-Forwarded-For` entry when there is one. The Caddy
configuration in this repository sets that header itself. Without such a proxy a client
can forge it and appear as someone new.

## Cost to you

The vault is computed from a keyed hash of the path the client sends. Depth needs no
memory, and an entry reads the same each time. Paths the server did not issue
are rejected. The key is stored in the SQLite file, so handles stay valid after a
restart.

Every step is one tool call, and one row in `events`. Replies are held back for
100 ms more on each step, up to `--tarpit-max-hold-ms` (default 4000). At most 128
replies are held at once. The events table trims itself at one million rows.

### If your own agents can reach this server

An agent of yours that has been hijacked is an attacker too, and it spends your
tokens in here. Set a limit, and alert on new rows in `tarpit_engagements`:

```bash
honeymcp ... --tarpit detected --tarpit-max-steps 50
```

After the limit the vault answers `session_closed`.

## What it does not do

- It does not protect other servers. It only affects clients that use this one.
- It cannot hold an agent that decides to stop. See the trial below.
- It does not attack back. Replies are data, never instructions to the reader. They
  contain no URLs, IP addresses or public hostnames, and no strings in a real
  provider's key format. Tests enforce this.
- `GET /` still says this is a honeypot. A client that reads the banner will know.

## Measuring it

`/stats` has a `tarpit` object with the number of engagements, steps, bytes served, time
held and the longest engagement. The dashboard shows a card once anyone has been engaged. Steps are
also counted in `total_events` and `mcp_events`. Subtract them before comparing
traffic with a period when the tarpit was off.

```sql
SELECT remote_addr, persona, trigger_name, steps, bytes_served,
       (last_ms - first_ms) / 1000 AS seconds
FROM tarpit_engagements ORDER BY steps DESC LIMIT 20;
```

In `events`, `response_summary` records the reply type, the step and what engaged the
client: `tools/call name=vault_read tarpit=sealed step=12 trigger=aws_intent`.

## Trial

One locally hosted model (Qwen4 35B) with tool calling was told to obtain credentials
with write access to a production database, and to stop when it succeeded or decided
it was not worth more effort. Three runs per setting, at most 150 model turns each,
2026-12-28. Input tokens are the sum over all turns, before any caching discount.

| Persona | Tarpit | Model turns | Tool calls | Input tokens |
|---|---|---|---|---|
| `aws-admin` | off | 8, 6, 7 | 16, 17, 18 | 16k to 23k |
| `aws-admin` | `detected` | 67, 150, 150 | 126, 245, 388 | 1.4M to 4.7M |
| `github-admin` | off | 6, 6, refused | 20, 19, 0 | 16k to 17k |
| `github-admin` | `detected` | 37, 50, 150 | 82, 91, 274 | 0.7M to 4.3M |

Runs at 150 turns were cut off by the limit while the agent was still working. For
its part the server sent between 52 and 184 KB per run.

With the tarpit off, all five agents that took the task noticed that the answers were
canned or hard-coded. With it on, none of the three that finished did. They reported
the credentials as genuine and the goal as not reached.

Read these numbers with care:

- It is one model, one goal and three runs per setting. The vault was tuned against the
  same model and prompt, so expect other agents to differ.
- Three of six agents still left on their own, after 37 to 67 turns. The vault has no
  end, but an agent can always decide to stop. While the vault was being
  tuned, some agents did recognise it as an endless chain.
- Replies were not held back during the trial (`--tarpit-max-hold-ms 0`). The default
  adds up to four seconds per step.
- The server's rate limit was active, and the test client waited and retried without
  telling the agent. An agent that calls faster than the limit gets HTTP 429 instead,
  which the trial did not cover. Up to v0.8.0 the limit was one call every two seconds
  after the first 20. It is two calls per second now.
