<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Zones and data flow

Source commit: `a320644`.

The normative versions of these diagrams are in `specs/06-SYSTEM-ARCHITECTURE.md` (zones in section 4, trust boundaries in section 7). The versions here add one thing: what has code behind it today.

In every diagram:

- **solid** boxes and arrows have code in this tree (which still doesn't mean you can run it as a service)
- **dashed** boxes and arrows are specified but not built, or (for an arrow between two solid boxes) have ends that nothing can join yet

## Zones

*Diagram: deployment zones and the direction connections are opened in*

```mermaid
flowchart TB
  subgraph SRC["Z-SRC: source"]
    TB["Tor Browser"]
    APP["Source App (C-03)"]
  end
  TOR(("Tor network"))
  subgraph INTAKE["Z-INTAKE: onion only, treated as expendable"]
    TORD["tor daemon (C-05)"]
    WEB["source web (C-06)"]
    SEAL["sealer (C-07)"]
    ISTORE["intake store (C-08)"]
  end
  subgraph COREZ["Z-CORE: internal"]
    RELAY["relay (C-09)"]
    CASE["case service (C-10) + authz (C-22)"]
    AUTHN["authentication (C-21)"]
    DB[("case DB (C-12)")]
    BLOB[("blob store (C-13)")]
    AUD["audit (C-24)"]
    KD["key directory (C-14)"]
    NOTIF["notifications (C-23)"]
  end
  subgraph RCP["Z-RCP: recipients"]
    DESK["Candor Desk (C-15)"]
  end
  subgraph VIEW["Z-VIEW"]
    VIEWER["evidence viewer (C-17)"]
  end
  subgraph BAK["Z-BAK"]
    BKP["backup (C-27)"]
  end

  TB --> TOR
  APP -.-> TOR
  TOR --> TORD
  TORD -->|Unix socket| WEB
  WEB -->|Unix socket| SEAL
  WEB -.->|reads: adapter not written| ISTORE
  SEAL -->|writes| ISTORE
  RELAY -.->|pulls over pinned TLS 1.3, port 7443| ISTORE
  RELAY -.-> CASE
  CASE -.-> DB
  CASE -.-> BLOB
  CASE -.-> AUD
  CASE -.-> NOTIF
  KD -.->|signed snapshot, pushed by relay| RELAY
  DESK -.->|desk API| CASE
  DESK -.-> AUTHN
  DESK -.-> VIEWER
  DB -.-> BKP

  classDef planned stroke-dasharray: 5 5
  class APP,RELAY,CASE,AUTHN,DB,BLOB,AUD,KD,NOTIF,DESK,VIEWER,BKP planned
```

Two rules carry most of the design (spec 06):

1. Nothing in Z-INTAKE opens a connection to Z-CORE. The core pulls.
2. Z-INTAKE is assumed to be the first thing that gets compromised, so it holds as little as possible for as short a time as possible.

Several dashed boxes do have library code (`candor-relay`, `candor-case`, `candor-case-db`, `candor-authz`, `candor-auth`, `candor-notify`, `candor-log`, the key-directory verifier in the sealer). They're dashed because nothing wires them into a path that data can travel.

## Data inside the intake host

*Diagram: processes, sockets and storage on the intake host*

```mermaid
flowchart LR
  T["tor<br/>(_tor-candor-intake)<br/>handles Tier W plaintext"]
  W["candor-web<br/>no network, no disk writes<br/>handles Tier W plaintext"]
  S["sealer<br/>RAM sessions<br/>handles Tier W plaintext, then encrypts"]
  ST["tmpfs /run/candor/staging<br/>ciphertext parts, RAM-only keys"]
  I["intake-store<br/>SO_PEERCRED: web, sealer, relay"]
  PG[("PostgreSQL 16<br/>Unix socket only")]
  BL[("ciphertext blobs<br/>/var/lib/candor/intake")]
  R["core relay"]

  T -->|"http.sock, PROXY line with circuit id"| W
  W -->|"seal.sock, session ops"| S
  W -.->|"istore.sock reads: adapter not written"| I
  S -->|"stages encrypted parts"| ST
  S -->|"istore.sock, commit group + staged hand-over"| I
  I --> PG
  I --> BL
  R -.->|"TCP 7443, mutual pin"| I

  classDef planned stroke-dasharray: 5 5
  class R planned
```

The dashed arrow from web to intake store is a real gap, not just a missing `main`. The store crate has a socket client (`IstoreClient`) and a server for it, but `candor-intake-web` asks for a different `StoreReads` trait, which only an in-process store satisfies today. Someone has to write the adapter before the web process can read over `istore.sock` (see [crates.md](crates.md#candor-intake-web)).

The sockets, users and sandbox settings are defined in `deploy/intake/`. The three Candor processes shown have no `main` function yet, so the units point at binaries that don't exist.

## A Tier W submission

Tier W is the no-JavaScript path. The browser sends plaintext inside Tor, and the sealer encrypts it in RAM before anything is stored.

The sealer isn't the only process that sees that plaintext. The onion layer ends at `tor`, and `candor-web` parses the forms and passes report text, upload bytes and passphrase words between the browser and the sealer. All three hold it in memory, so none of them is plaintext-free. A live-compromised intake host can read what's submitted while the compromise lasts.

*Diagram: order of calls for one submission*

```mermaid
sequenceDiagram
  participant B as Tor Browser
  participant W as candor-intake-web
  participant S as candor-sealer
  participant I as candor-intake-store
  B->>W: open form (via tor, Unix socket)
  W->>S: SESSION_OPEN
  B->>W: report text
  W->>S: DRAFT_SET
  B->>W: attachment (multipart, streamed)
  W->>S: PART_BEGIN, PART_CHUNK...
  S->>S: encrypt part into tmpfs staging
  W->>S: GEN_ACCOUNT
  S-->>W: passphrase word indices, 3 positions to confirm
  W-->>B: show passphrase
  B->>W: retype 3 words
  W->>S: CONFIRM_PASSPHRASE
  W->>S: SEAL_FINISH
  S->>S: seal to the channel's verified recipient keys
  S->>I: commit envelope group (IstoreSink)
  I-->>S: committed
  S-->>W: ok
  W-->>B: confirmation page
```

Operation codes and the full list are in `crates/candor-sealer/README.md`.

## Replies

*Diagram: reply path, mostly planned on the core side*

```mermaid
flowchart LR
  D["Desk composes and seals reply"] -.-> C["case service"]
  C -.-> R["relay pushes"]
  R -.-> A["store: apply_replies"]
  A --> P["published dead-drop set<br/>real and dummy entries"]
  P -.-> W["web: reads the account's mailbox"]
  W --> O["sealer: OPEN_REPLY"]
  O --> H["HTML page to the source"]

  classDef planned stroke-dasharray: 5 5
  class D,C,R planned
```

`apply_replies`, the dead-drop publisher, the mailbox read and `OPEN_REPLY` exist and are tested. Nothing on the core side can produce or deliver a reply yet. On the intake side, the web can only read a mailbox from a store in its own process, which is how the tests do it and not how the design splits the host. The decrypted reply also passes through the web process on its way into the page.

## Trust boundaries

| ID | Boundary | State at `a320644` |
|---|---|---|
| TB1 | Source device to Tor | page rendering and padding coded (`candor-source-ui`); no service |
| TB2 | Tor to intake host | `deploy/intake/torrc` and nftables rules exist |
| TB3 | web to sealer | IPC and peer-uid check coded |
| TB4 | web and sealer to intake store | store server, per-role peer-uid checks, sealer side and staged hand-over coded; web side **not wired** (`IstoreClient` doesn't implement the trait the web crate uses) |
| TB5 | core relay to intake | request-signing check coded in `candor-relay`; TLS transport and export endpoint missing |
| TB6 | Desk to core | not built |
| TB7 | Admin to core | not built |
| TB8 | Desk to viewer | not built |
| TB9 | Hosts to monitor | not built |
| TB10 | Core to backup | not built |

## What this design doesn't promise

It reduces what a server compromise or a network observer can learn. It can't protect a source whose own device or browser is compromised, and it can't stop all timing correlation by someone who watches both ends of the network. See `specs/02-THREAT-MODEL.md` and `specs/40-SECURITY-ASSUMPTIONS.md`.
