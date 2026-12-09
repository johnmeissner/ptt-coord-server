# PTT coordination server

Coordination and relay server for [Mesh PTT](https://github.com/johnmeissner/ptt-custom), the
peer-to-peer push-to-talk app. Phones work without it on a local network; with it they reach
each other anywhere, through NAT, and across federated servers.

What it does:

- **Relays** encrypted frames between phones that can't reach each other directly (one
  namespace per mesh, identified by a network ID derived from the mesh key).
- **Presence**: tells each phone who else is reachable (here and on federated servers).
- **NAT traversal**: tells phones their public UDP address so private calls can go direct.
- **Announce cache**: newcomers immediately learn every phone's identity and current prekey.
- **Store and forward**: keeps private messages for offline phones (default 24 h).
- **Federation**: servers sharing a secret link up, share connected phones, route between each
  other and gossip each other's addresses, so the server mesh fills itself in and heals. Phones
  get the list of federated servers as fallbacks.
- **Battery-friendly keepalive**: the server sends the WebSocket pings (default every 240 s), so
  phones need no timers of their own and can sleep.

It never holds a mesh or talkgroup key: it sees routing headers and ciphertext only. Phones
authenticate with their identity key (Ed25519 challenge). Go standard library only.

## Run with Docker Compose

```
git clone https://github.com/johnmeissner/ptt-coord-server && cd ptt-coord-server
cp .env.example .env      # set DOMAIN, LETSENCRYPT_EMAIL, CLOUDFLARE_API_TOKEN, SERVER_ID, PUBLIC_URL, FED_*
docker compose up -d
```

The `certbot` container gets and renews a Let's Encrypt certificate for `DOMAIN` with a
Cloudflare DNS challenge (the API token stays in `.env`), and the server picks up renewals
without a restart. Open **8443/tcp** (HTTPS/WebSocket) and **7480/udp** (address discovery for
NAT traversal). In the app the address is `https://ptt1.example.com:8443`; a URL without a port
means 8443, so `ptt1.example.com` works too. A server behind a proxy on 443 is entered with
`:443`.

## Run over NetBird

`docker-compose.netbird.yml` adds a NetBird client container and runs the server inside its
network, so the server joins your NetBird network as its own peer (no NetBird needed on the
host):

```
# in .env: NB_SETUP_KEY=<setup key from the NetBird dashboard>
#          NB_MANAGEMENT_URL=<your management URL, if self-hosted>   NB_HOSTNAME=ptt-coord
docker compose -f docker-compose.netbird.yml up -d
docker compose -f docker-compose.netbird.yml exec netbird netbird status   # shows the NetBird IP
```

Set `COMPOSE_FILE=docker-compose.netbird.yml` in `.env` to use plain `docker compose` commands.

- Phones and other servers on NetBird reach it at its NetBird address on 8443. The certificate
  is for `DOMAIN`, so point `DOMAIN`'s DNS record at the NetBird IP (Let's Encrypt's DNS
  challenge works for private addresses), or add a NetBird DNS record with that name.
- It is also reachable on the host's local addresses: the stack publishes 8443/tcp and
  7480/udp on the host, for phones on the LAN (or the internet, if forwarded) without NetBird.
  Delete the `ports:` block of the `netbird` service to serve over NetBird only.
- The NetBird client in the stack accepts no NetBird routes (network routes or exit nodes) and
  doesn't act as a routing peer (`NB_DISABLE_CLIENT_ROUTES`, `NB_DISABLE_SERVER_ROUTES`). So
  a route your NetBird network advertises for the server's LAN, or an exit node, can't pull
  its replies to local phones into the tunnel; only traffic to NetBird peers uses NetBird.
- NetBird access policies must let the phones' NetBird group reach this peer on 8443/tcp and
  7480/udp, and the servers reach each other on 8444/tcp.
- **Federation goes only over NetBird.** The stack sets `FED_LISTEN=:8444`, so servers share
  peers on port 8444, which isn't published on the host, and only with NetBird addresses
  (`FED_ALLOW_NETS`, default `100.64.0.0/10`). The public 8443 port doesn't serve federation at
  all, and the server won't dial another server whose address isn't on NetBird. Put the other
  servers' NetBird addresses in `FED_PEERS`, e.g. `http://100.92.10.4:8444` (NetBird IPs are
  stable; NetBird DNS names like `http://ptt2.netbird.cloud:8444` work too). Each server
  advertises its own NetBird IP automatically, so the rest are found by gossip. Plain HTTP is
  fine here: NetBird encrypts the link and `FED_SECRET` authenticates it. Phones are still told
  the other servers' `PUBLIC_URL`s for failover.
- The peer's NetBird identity is kept in the `netbird-client` volume, so re-creating the
  container doesn't add a new peer.

The image is published as `ghcr.io/johnmeissner/ptt-coord-server` (`:latest` and
`:<version>`), and every release also has plain binaries for Linux, Windows and macOS.

Behind a TLS-terminating reverse proxy, leave `TLS_CERT` empty (plain HTTP) and make sure the
proxy passes WebSocket upgrades on `/v1/ws` and `/v1/fed` and doesn't time out idle connections
sooner than `PING_INTERVAL`.

## Updating

`docker compose up -d` fetches the newest image every time (`pull_policy: always`). The first
log line shows the running version: `docker compose logs ptt-coord | head -1`. To build from
this checkout instead: `docker build -t ghcr.io/johnmeissner/ptt-coord-server:latest .` and
set `pull_policy: never`.

## Configuration (environment)

| Variable | Default | Meaning |
|---|---|---|
| `LISTEN` | `:8443` | HTTPS (or HTTP) listen address. |
| `TLS_CERT`, `TLS_KEY` | – | Certificate files (reloaded when renewed). Empty = plain HTTP. |
| `UDP_LISTEN` | `:7480` | UDP address reflector for NAT traversal. |
| `UDP_PUBLIC_PORT` | port of `UDP_LISTEN` | UDP port to tell phones, if mapped differently. |
| `SERVER_ID` | hostname | Unique name in the federation. |
| `PUBLIC_URL` | – | `https://name:8443` other servers and phones use to reach this one. |
| `FED_SECRET` | – | Shared by all federated servers. Empty = standalone. |
| `FED_PEERS` | – | Servers to link with, comma separated (quotes, spaces, semicolons and newlines also work). One reachable server is enough, but list several in case one is down; the same list can be used on every server (a server skips itself). Unreachable ones are retried. |
| `FED_INSECURE` | `false` | Accept self-signed certificates on federation links. |
| `FED_LISTEN` | – | Serve federation on this separate plain-HTTP address (e.g. `:8444`) instead of `LISTEN`, for a private network like NetBird. `/v1/fed` is then not served on `LISTEN`. |
| `FED_ALLOW_NETS` | `100.64.0.0/10` with `FED_LISTEN`, else any | Federate only with addresses in these networks, both directions. `none` = no restriction. |
| `FED_URL` | auto | How other servers reach this one's federation endpoint. Default: with `FED_LISTEN`, `http://<this server's address in FED_ALLOW_NETS>:<port>` (its NetBird IP); otherwise `PUBLIC_URL`. |
| `ACCESS_TOKEN` | – | If set, phones must present it (app: server entry → Access token). Also protects `/v1/stats`. |
| `ALLOWED_NETWORKS` | – | Only serve these network IDs (32 hex digits; shown in the app under Mesh key). |
| `PING_INTERVAL` | `240` | Seconds between keepalive pings to phones. Longer saves battery; keep it below the shortest NAT/firewall TCP idle timeout your phones see. |
| `STORE_TTL` | `24h` | How long messages for offline phones are kept. |
| `STORE_MAX` | `200` | Stored messages per offline phone. |
| `ANNOUNCE_TTL` | `48h` | How long announces of departed phones are cached. |
| `VERBOSE` | `false` | Log federation dial errors. |

Endpoints: `/v1/ws` (phones), `/v1/fed` (servers), `/v1/ping` (latency probe), `/healthz`,
`/v1/stats` (counts only).

## Federation when not every server reaches every other

Servers link with every server they can reach (from `FED_PEERS` and by gossip). Where two
servers can't reach each other, they still share phones through any server both reach: talkgroup
audio, presence, and private calls and messages pass through it. Presence is refreshed every
2 minutes and forgotten after 5 minutes without a refresh, so a lost server or link clears
itself; when a link drops, the server asks the others which phones are still reachable another
way. Each server's log and `/v1/stats` show which servers it is linked with.

## Federation example

Three servers, each with the same `FED_SECRET`:

```
ptt1: PUBLIC_URL=https://ptt1.radiomesh.me:8443
ptt2: PUBLIC_URL=https://ptt2.radiomesh.me:8443  FED_PEERS=https://ptt1.radiomesh.me:8443
ptt3: PUBLIC_URL=https://ptt3.radiomesh.me:8443  FED_PEERS=https://ptt2.radiomesh.me:8443
```

ptt3 learns about ptt1 through ptt2 and links with it directly. Add a fourth server later with
any one of them in `FED_PEERS`, and nothing else changes. A phone on ptt1 talks to a phone on
ptt3, private messages wait on whichever server the sender used until the recipient shows up
anywhere in the federation, and phones learn all servers as fallbacks.

## Checking federation and certificates

- When the certificate loads, the log says which names it covers and whether its chain is
  trusted. When a phone rejects it, the log says why, e.g. the phone connected by IP address or
  by a name the certificate doesn't cover (`tls: unknown certificate` / `bad certificate`).

- The log shows `federation: linked with <id>` for each server and, every time the reason changes,
  `federation: can't reach <url>: <why>` (wrong secret, not on NetBird, federation off there…).
- `GET /v1/stats` (with `Authorization: Bearer <ACCESS_TOKEN>` if set) lists linked servers and
  the ones that can't be reached, with the error.
- In the apps, **Test connection** on a server shows how many servers it is linked with.

## Protocol

See [PROTOCOL.md](PROTOCOL.md).

## Releases

Every push to `main` runs the tests (`go test -race`), builds the binaries and the multi-arch
Docker image, and publishes a GitHub Release with the commits since the previous release as
release notes.
