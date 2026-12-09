# Mesh PTT protocol (v1)

How Mesh PTT phones find each other, route traffic and encrypt it. The reference
implementation is [`mesh/`](mesh/src/main/java/me/radiomesh/mesh); the coordination server is
[ptt-coord-server](https://github.com/johnmeissner/ptt-coord-server).

## Keys

| Key | Where it comes from | What it does |
|---|---|---|
| **Identity** | Ed25519, made on first start, never leaves the phone | Node ID = first 16 bytes of SHA-256(public key). Signs announces, envelopes, link handshakes. |
| **Prekeys** | X25519, a new one every hour; private halves erased after the retention period (default 24 h) | Recipients' half of every transmission's key exchange → forward secrecy. |
| **Mesh key** | Configured (app or MDM): passphrase or 32 random bytes | Membership. Phones with the same mesh key form one mesh. |
| **Talkgroup key** | Configured per talkgroup | Who can hear a talkgroup. |

Keys are parsed as 64 hex digits or base64 of 32 bytes; anything else is a passphrase,
stretched with PBKDF2-HMAC-SHA256 (100,000 iterations, salt `radiomesh-ptt/mesh` or
`radiomesh-ptt/talkgroup`).

Derived with HKDF-SHA256 (no salt) from the mesh key: network ID (16 bytes, info
`ptt network id v1`), announce key (`ptt announce v1`), link key (`ptt link v1`), control key
(`ptt control v1`). From a talkgroup key: its routing tag (16 bytes, `ptt talkgroup tag v1`).
A talkgroup's name is only a local label; the tag depends on the key alone.

Symmetric encryption is AES-256-GCM everywhere (hardware accelerated on ARMv8 phones).

## Frames

Everything routed through the mesh is a frame:

```
ver(1)=1  type(1)  hops(1)  flags(1)  packetId(8)  src(16)  dst(16)  body…
```

* `dst`: a node ID (unicast), a talkgroup tag (flag `GROUP` 0x01), or zeros (broadcast).
* flags: `GROUP` 0x01, `PRIVATE` 0x02, `STORE` 0x04 (unicast message a server may hold for an
  offline recipient).
* `packetId` is random; relays and servers drop duplicates by it. `hops` grows by one per relay
  (max 8 on phones, 16 on servers).

| Type | Body |
|---|---|
| `0x01` ANNOUNCE | nonce(12) + AES-GCM(announce key, aad = src) of: edPub(32) ts(8) prekeyId(4) prekeyPub(32) flags(1) name(str8) nTags(1) tags(16·n) signature(64) |
| `0x10` VOICE_KEY | envelope (below); payload = name(str8) codec(1) sampleRate(2) frameMs(1) |
| `0x11` VOICE | streamId(8) seq(2) flags(1, bit0 = end) + AES-GCM(content key, nonce = streamId‖seq‖0000, aad = first 11 bytes) of the audio packet |
| `0x20` MESSAGE | envelope; payload = the message (app: JSON `{"v":1,"level":"alarm\|notice\|text","text":…,"id":…}`) |
| `0x30` PUNCH | nonce(12) + AES-GCM(control key, aad = src‖dst) of: reply(1) n(1) n × [family(1) ip(4/16) port(2)] |

Announce signatures cover `"PTTANN1" ‖ nodeId ‖ plaintext-before-signature`.

### Envelope (end-to-end encryption with forward secrecy)

```
streamId(8) ts(8) senderEdPub(32) ephPub(32) chunk(1) chunks(1) n(1)
  n × [ recipient(8) prekeyId(4) wrappedKey(48) ]
payloadLen(2) payload
signature(64)
```

1. The sender picks a random 256-bit **content key** and a fresh **ephemeral X25519 key**.
2. For each recipient (talkgroup members, or the one private-call/message recipient, as known
   from their announces): `wrapKey = HKDF(salt = talkgroup key | mesh key, ikm = X25519(eph,
   recipient prekey), info = "ptt wrap v1" ‖ streamId ‖ recipientId ‖ dst)`;
   `wrappedKey = AES-GCM(wrapKey, nonce 0, aad = ephPub, contentKey)`.
3. `payload = AES-GCM(contentKey, nonce = streamId‖FFFF‖0000, aad = streamId, plaintext)`.
4. Signed with the sender's identity: `"PTTSEAL1" ‖ ver type flags src dst ‖ body-before-signature`.
   (Packet ID and hops aren't signed, so a key frame can be resent under a new packet ID.)

Groups larger than 16 are split into several envelopes ("chunks") with the same stream ID and
ephemeral key. A new transmission or message gets a new content key and ephemeral key.

So to decrypt, a phone needs the pre-shared key **and** its own unexpired prekey. Once the
ephemeral key (erased right after sending) and the prekey (erased after the retention period)
are gone, recorded traffic can't be decrypted even with every long-term key: **forward
secrecy**. Relays and coordination servers only ever see ciphertext and routing headers.

A phone that receives an envelope with no wrap for it re-announces (at most once a minute) so
the sender learns its prekey for next time.

## Links

### Coordination server (WebSocket over HTTPS, `/v1/ws`)

Binary messages; first byte is the op.

| Dir | Op | Content |
|---|---|---|
| S→C | `0x81` CHALLENGE | nonce(32) pingInterval(2) serverId(str8) |
| C→S | `0x01` HELLO | ver(1) networkId(16) edPub(32) sig(64) tokenLen(1) token — sig over `"PTTSRV1" ‖ nonce ‖ networkId ‖ nodeId` |
| S→C | `0x82` WELCOME | serverId(str8) pingInterval(2) udpPort(2) |
| S→C | `0x88` SERVERS | n(1) n × url(str8): servers this one is federated with |
| S→C | `0x83` PRESENCE | n(2) n × nodeId(16): everyone reachable through the server (federation included) |
| S→C | `0x89` WHERE | n(2) n × [nodeId(16) serverId(str8)]: which server each phone is connected to (sent with PRESENCE and on changes; apps show it in the peer list) |
| S→C | `0x84` / `0x85` | JOINED / LEFT nodeId(16) |
| C→S | `0x02` SUBSCRIBE | n(1) n × tag(16): talkgroups to receive voice for |
| both | `0x03` / `0x86` | FRAME: a mesh frame |
| S→C | `0x87` ERROR | code(1) text |

The server keeps one namespace per **network ID** (derived from the mesh key; it reveals
nothing about the key) and routes on frame headers: broadcasts to everyone, group frames to
subscribers of the tag, unicast to the recipient (or to the federated server hosting it). It
caches each phone's latest announce (so newcomers learn about offline phones and their
prekeys) and stores `STORE`-flagged messages for offline phones (default 24 h).

**Battery:** the server sends the WebSocket pings (default every 240 s); the phone just answers
them from its reader thread. The phone keeps no timers of its own for the connection and can
sleep between pings.

### UDP (LAN, hole-punched, fixed peers; default port 7480)

```
BEACON  A0 nonce(12) AES-GCM(link key, aad=A0)  nodeId(16) ts(8) port(2)
HELLO   A1 nonce(12) AES-GCM(link key, aad=A1)  nodeId(16) edPub(32) eph(32) ts(8) reply(1) sig(64)
DATA    A2 sender(8) counter(8) AES-GCM(session key, nonce = 0000‖counter, aad = first 17 bytes) frame
STUN    B0 nonce(8)  →  B1 nonce(8) family(1) ip port(2)        (to the server's UDP port)
```

* **Beacons** are broadcast on the LAN every 5 minutes (and on network changes / screen on);
  only phones with the same mesh key can read them.
* **Hello** signatures cover `"PTTLNK1" ‖ nodeId ‖ eph ‖ ts`. Session keys =
  `HKDF(link key, X25519(eph_a, eph_b), "ptt link keys v1" ‖ lowId ‖ highId)` split into one key
  per direction. Counters are checked against a 1024-packet replay window.
* LAN and fixed-peer links have no keepalives (they expire after 12 minutes of silence).
  Hole-punched links (private calls) are kept alive every 12–15 s only while the call is going on.

### NAT traversal (private calls)

When a private call starts between two phones on a server, each asks the server's UDP port for
its public address (STUN), sends a `PUNCH` with its candidates (public + local addresses) through
the server, and both fire hellos at each other's candidates for a few seconds. If a direct link
comes up, the call's audio goes direct; otherwise it stays relayed by the server.

## Routing and self-healing

Every phone (with relaying on, the default) passes frames on, Reticulum-style:

* between the server and LAN/fixed-peer neighbours that aren't on a server themselves, and
* between LAN neighbours (other segments), up to 8 hops,

with duplicate suppression by packet ID. Announces flood the same way, so every phone learns
which neighbour leads to which phone (path = the link the freshest announce arrived on). A new
link immediately exchanges known announces. When links or servers drop, paths expire and the
next announces route around the gap. Each phone re-announces every 30 minutes, on reconnect, and
on any change (name, talkgroups, prekey rotation).

## Federation (server ↔ server, `/v1/fed`)

Servers sharing `FED_SECRET` link over WebSockets (HMAC-authenticated hello), exchange which
phones are connected where, flood broadcast/group frames to each other (duplicate-suppressed),
route unicast frames to the server hosting the recipient, hand over stored messages when the
recipient turns up elsewhere, and gossip each other's federation URLs. So configuring one peer
is enough; the server mesh fills itself in. Phones receive the federated servers' public URLs
and use them as fallbacks.

Hello (v3, both directions, first message): `0x01` id(str8) fedUrl(str8) publicUrl(str8) ts(8)
nonce(16) mac(32), with mac = HMAC-SHA256(FED_SECRET, "PTTFED3"‖id‖0‖fedUrl‖0‖publicUrl‖ts‖nonce)
and |now − ts| ≤ 300 s. One link per pair of servers: a server reached under a second URL is
recognised by its ID and not dialed again, and an established link is never replaced.

Presence is carried hop by hop, so servers that aren't linked directly still learn each other's
phones and route unicast frames through a server both reach. `0x04` JOIN / `0x05` LEAVE:
origin(str8) seq(8) netId(16) nodeId(16), where origin is the server the phone is connected to
and seq its UnixNano timestamp. A server applies a JOIN only if seq is newer than its entry, and a
LEAVE only if it comes from the entry's origin, and passes on only what it applied. Origins
refresh their entries every 2 min; entries older than 5 min expire. On a new link a server sends
its whole table except entries learned from that link (split horizon); `0x07` TABLE REQUEST asks
for it again after a link drops. `0x02` PEERS gossips federation URLs; `0x06` FRAME carries
netId(16) + frame.

With `FED_LISTEN`, federation runs on its own listener inside a private network (NetBird) and
`FED_ALLOW_NETS` restricts both incoming links and outgoing dials to that network.
