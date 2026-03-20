# N3FJP Inter-Instance TCP Network Protocol

I had interest in building my own custom bridge to integrate custom tools with N3FJP's amazing Field Day Logger via the TCP connection, but there is no public documentation of the protocol. This document captures my findings from reverse-engineering the protocol through Wireshark captures and testing with a Python probe.

*Much of this information was compiled with the help of AI, but all details have been manually verified against real N3FJP client traffic as of FieldDay version* **6.6.10**

> **This is not the N3FJP HTTP/XML API** ([n3fjp.com/help/api.html](https://www.n3fjp.com/help/api.html)), which is only used to connect to a local N3FJP instance, not used to connect to a network server instance.
> This is the internal TCP protocol used when multiple N3FJP instances network together over LAN ([n3fjp.com/FDInfoTips.html](https://www.n3fjp.com/FDInfoTips.html)).

---

## Transport & Framing

| Property | Value |
|---|---|
| Transport | TCP |
| Encoding | UTF-16 Little-Endian (no BOM) |
| Default port | 1000 |
| Message format | `<BOR>` … `<EOR>` + 6-byte terminator |

### Record Terminator

Every frame **must** end with exactly these 6 bytes:

```
03 00  04 00  07 00
ETX    EOT    BEL    (UTF-16-LE)
```

This is the per-message flush signal. N3FJP buffers all incoming data until this byte
sequence arrives, then processes the accumulated frame. Without it, messages are not acted
on until the TCP connection closes.

### Frame Structure

```
[ <BOR> ][ ... content ... ][ <EOR> ][ 03 00 04 00 07 00 ]
                                      ^^^^^^^^^^^^^^^^^^^
                                      RECORD_TERMINATOR (always present)
```

Two message types — `OPEN` and `CHECK` — omit `<EOR>` (the terminator still follows):

```
[ <BOR> ][ <NTWK><OPEN> ][ 03 00 04 00 07 00 ]
```

---

## Connection Flow

```
CLIENT                                          SERVER
  │                                               │
  │── BAMS (station, band, mode) ────────────────►│  ← report Band And Mode Status
  │── NTWK OPEN ─────────────────────────────────►│  ← request initial state sync?
  │                                               │
  │◄─ BAMS (echo of our own BAMS) ────────────────│
  │◄─ NTWK CLEAR ─────────────────────────────────│  ← wipe local state
  │◄─ NTWK GET (QSO #1) ──────────────────────────│  ╮
  │◄─ NTWK GET (QSO #2) ──────────────────────────│  │ one per existing QSO
  │◄─ NTWK GET (QSO #n) ──────────────────────────│  ╯
  │◄─ NTWK LIST ──────────────────────────────────│  ← initial sync complete
  │                                               │
  │◄─ WHO ────────────────────────────────────────│  ← server roll-call
  │── BAMS ──────────────────────────────────────►│  ← our reply
  │◄─ BAMS (station A) ───────────────────────────│  ╮
  │◄─ BAMS (station B) ───────────────────────────│  │ roster of all connected stations
  │◄─ BAMS (us, echoed) ──────────────────────────│  ╯
  │                                               │
  │             ── normal operation ──            │
  │                                               │
  │   every 30s:                                  │
  │── BAMS ──────────────────────────────────────►│  ← we report Band And Mode Status
  │◄─ BAMS (echo) ────────────────────────────────│  ← Server echoes to all clients
  │                                               │
  │   every 30s:                                  │
  │── NTWK CHECK ────────────────────────────────►│  ← we query network data
  │◄─ NTWK CHECK response (COUNT, LAST) ──────────│  ← Server replies with current log counts
  │                                               │
  │   when logging a QSO:                         │
  │── NTWK ADD ──────────────────────────────────►│  ← we add a new QSO
  │◄─ NTWK ADD (echo to all) ─────────────────────│
  │                                               │
  │   when editing a QSO:                         │
  │── NTWK EDIT ─────────────────────────────────►│  ← we edit an existing QSO
  │◄─ NTWK EDIT (echo to all) ────────────────────│
  │                                               │
  │   when deleting a QSO:                        │
  │── NTWK DELETE ───────────────────────────────►│  ← we delete an existing QSO
  │◄─ NTWK DELETE (echo to all) ──────────────────│
  │                                               │
  │   when sending chat:                          │
  │── MESG ──────────────────────────────────────►│  ← we send a chat message
  │◄─ MESG (echo to all) ─────────────────────────│
```

---

## Message Reference

### BAMS — Band And Mode Status

> Acronym seems to stand for **Band And Mode Status**.

Sent by each client on connect, every 30 seconds as a presence heartbeat, and immediately
whenever band or mode changes. The server echoes every BAMS it receives to **all** connected
clients (including the original sender).

```xml
<BOR><BAMS><STATION>FieldDay02</STATION><BAND>20</BAND><MODE>CW</MODE><EOR>
```

| Tag | Example | Description |
|---|---|---|
| `<STATION>` | `FieldDay02` | Station/computer name |
| `<BAND>` | `20` | Current band in meters (10, 15, 20, 40, 80, 160) |
| `<MODE>` | `CW` | Current mode (`CW`, `PH`, `DIG`) |

---

### NTWK — Network Transactions

The core message type. All log operations use this wrapper. The `<TRANSACTION>` tag
(or the special `<OPEN>` / `<CHECK>` tags) determines the action.

#### OPEN — Handshake?

Sent by the client immediately after connecting. Triggers the server to send the full
initial sync (`CLEAR` → `GET` × n → `LIST`).

```
<BOR><NTWK><OPEN>  [no <EOR> — just RECORD_TERMINATOR]
```

> No `<EOR>`, no closing tags.  I don't understand it, but this is the exact native format observed in real N3FJP client traffic.
> The server seems to accept variants with `<EOR>` but they are not the native form.

---

#### CHECK — QSO Count Query

Sent by each client every 30 seconds.  Seems to be a check for new QSOs.  Same no-`<EOR>` format as OPEN.

**Client sends:**
```
<BOR><NTWK><CHECK>  [no <EOR> — just RECORD_TERMINATOR]
```

**Server responds:**
```xml
<BOR><NTWK><FROM>SERVER</FROM><TRANSACTION>CHECK</TRANSACTION><XMLDATA><COUNT>3</COUNT><LAST>4</LAST></XMLDATA><EOR>
```

| Field | Description |
|---|---|
| `<COUNT>` | Number of **active** (non-deleted) QSOs in the log |
| `<LAST>` | Highest primary key ever assigned — **not reduced by deletes** |

`LAST` is a high-water mark. It only ever increases. A client can detect new QSOs by comparing
its last-known `LAST` value. A drop in `COUNT` without a change in `LAST` indicates a delete.
Clients seem to use `LAST + 1` to determine the key for their next ADD (see [Key Assignment](#key-assignment)).

---

#### CLEAR — Begin Initial Sync

Server-to-client only. Seems to signal the client to discard all its current cached logs, as it is always followed by a full sync.

```xml
<BOR><NTWK><TRANSACTION>CLEAR</TRANSACTION><EOR>
```

---

#### GET — QSO Delivery (Initial Sync)

Server-to-client only. One `GET` is sent per existing QSO, immediately after `CLEAR`.
Contains a full `<XMLDATA>` QSO record.

```xml
<BOR><NTWK><FROM>FieldDay01</FROM><TRANSACTION>GET</TRANSACTION><XMLDATA>...</XMLDATA><EOR>
```

`<FROM>` = the server's name (the server is the one sending this frame) The original logging machine is recorded inside `<XMLDATA>` as `<FLDCOMPUTERNAME>` and `<FLDSTATION>`.

---

#### LIST — End of Initial Sync?

Server-to-client only.  Sent after all `GET` messages have been delivered.  Seems to signal that the initial sync is complete and the client's log state is current.  Or maybe it tells the client to display the log now that all records have been sent.

```xml
<BOR><NTWK><TRANSACTION>LIST</TRANSACTION><EOR>
```

---

#### ADD — Log a New QSO

Sent by a client when a new QSO is logged. The server stores it and immediately broadcasts the same frame to **all** connected clients (including the sender), preserving the original `<FROM>` value.

```xml
<BOR><NTWK><FROM>FieldDay01</FROM><TRANSACTION>ADD</TRANSACTION><XMLDATA>...</XMLDATA><EOR>
```

`<FROM>` = the **computer hostname** of the client that sent this frame. The server echoes
it unchanged, so every client sees the originating machine's name. `<FLDSTATION>` inside
`<XMLDATA>` is the operator-configured N3FJP station name, which can differ
(e.g., `FROM=FieldDay01`, `FLDSTATION=2ndtest`).

See [Key Assignment](#key-assignment) for how `FLDPRIMARYKEY` is determined.

---

#### EDIT — Edit an Existing QSO

Sent by a client when an existing QSO is modified. The server broadcasts the updated record
to all clients. The **full QSO record** is sent — not a partial diff.

```xml
<BOR><NTWK><FROM>FieldDay01</FROM><TRANSACTION>EDIT</TRANSACTION><XMLDATA>...</XMLDATA><EOR>
```

The `<FLDPRIMARYKEY>` inside `<XMLDATA>` identifies which QSO is being replaced.

---

#### DELETE — Delete a QSO

Sent by a client to delete a QSO. `<XMLDATA>` contains **only the primary key integer** —
not a full record.

```xml
<BOR><NTWK><FROM>FieldDay01</FROM><TRANSACTION>DELETE</TRANSACTION><XMLDATA>3</XMLDATA><EOR>
```

After a delete, `CHECK` will show `COUNT` decreased by 1 but `LAST` unchanged.

---

### WHO — Station Roll-Call

Server-to-client only. Sent twice: (1) immediately after processing `OPEN`, and (2) after
sending `LIST`. This is a broadcast roll-call — it triggers every connected client to respond
with a `BAMS`. The server then relays all the received `BAMS` responses to everyone, giving
each client a full roster of currently connected stations immedietely without having to wait 30s.

```xml
<BOR><WHO><EOR>
```

Clients must respond to `WHO` with `BAMS`. Clients do not send `WHO` themselves.

---

### MESG — Chat Message

Sent by any client to broadcast a message. The server echoes it to all connected clients, preserving the original `<FROM>` value.

```xml
<BOR><MESG><TO></TO><FROM>2ndtest</FROM><MSGTXT>Hello everyone</MSGTXT><EOR>
```

| Tag | Example | Description |
|---|---|---|
| `<TO>` | *(empty)* | Target station name; empty string = broadcast to all |
| `<FROM>` | `2ndtest` | **Station name** of the sender (not the computer hostname) |
| `<MSGTXT>` | `Hello everyone` | Message text |

---

## QSO Data Fields

Used in `<XMLDATA>` blocks inside `GET`, `ADD`, and `EDIT` transactions.
Fields are normally transmitted in **alphabetical order** by tag name.

> Tags marked **[lookup]** are populated from N3FJP's callsign database. They are absent for callsigns that don't resolve.

| Tag | Example | Description |
|---|---|---|
| `<FLDBAND>` | `10` | Band in meters |
| `<FLDCALL>` | `W7SAA` | Contacted station callsign |
| `<FLDCLASS>` | `1H` | Contacted station's Field Day class (exchange) |
| `<FLDCOMPUTERNAME>` | `FIELD02` | Windows hostname of the logging machine |
| `<FLDCONTESTID>` | `ARRL-FD` | Contest identifier |
| `<FLDCONTINENT>` | `NA` | Continent code **[lookup]** |
| `<FLDCOUNTRYDXCC>` | `291` | DXCC entity number **[lookup]** |
| `<FLDCOUNTRYWORKED>` | `USA` | Country name **[lookup]** |
| `<FLDCQZONE>` | `05` | CQ Zone **[lookup]** |
| `<FLDDATESTR>` | `2026/03/19` | QSO date (`YYYY/MM/DD`) |
| `<FLDINITIALS>` | `AB` | Operator initials **[lookup]** |
| `<FLDITUZONE>` | `08` | ITU Zone **[lookup]** |
| `<FLDMODE>` | `DIG` | Mode (`CW`, `PH`, `DIG`) |
| `<FLDMODECONTEST>` | `DIG` | Contest mode category |
| `<FLDOPERATOR>` | `W1ABC` | Operator callsign **[lookup]** |
| `<FLDPOINTS>` | `0` | QSO point value |
| `<FLDPREFIX>` | `W7` | Callsign prefix **[lookup]** |
| `<FLDPRIMARYKEY>` | `5` | Unique QSO ID — client-assigned (see [Key Assignment](#key-assignment)) |
| `<FLDQSLR>` | `N` | QSL received (`Y`/`N`) |
| `<FLDQSLS>` | `N` | QSL sent (`Y`/`N`) |
| `<FLDSECTION>` | `WNY` | Contacted station's ARRL section (exchange) |
| `<FLDSPCNUM>` | `NNY` | Purpose unconfirmed; may hold pre-edit section value |
| `<FLDSTATE>` | `NY` | State **[lookup]** |
| `<FLDSTATION>` | `2ndtest` | N3FJP station name (operator-configured; may differ from `FLDCOMPUTERNAME`) |
| `<FLDTIMEONSTR>` | `22:13:35` | QSO time (`HH:MM:SS`, UTC) |
| `<FLDTRANSMITTERID>` | `0` | Transmitter ID (Field Day multi-transmitter tracking) |

---

## The `<FROM>` Field

`<FROM>` always identifies **whoever originated the frame** — The server seems to preserve `<FROM>` unchanged when echoing client frames; it only sets its own name when sending frames it originates.

| Message | `<FROM>` value | What it contains |
|---|---|---|
| `GET` | Server name | Server is replaying stored QSOs |
| `CHECK` response | Server name | Server is responding |
| `ADD` / `EDIT` / `DELETE` | Client **computer hostname** | Preserved by server when echoing (e.g. `2ndtest`) |
| `MESG` | Client **station name** | Preserved by server when echoing (e.g. `2ndtest`) |

The original logging machine for a QSO is permanently recorded inside `<XMLDATA>` as `<FLDCOMPUTERNAME>` and `<FLDSTATION>`.

---

## Key Assignment

Clients send what they **(expect)** the `FLDPRIMARYKEY` to be in their ADD frame;  the server rebroadcasts it as-is, but what is actually stored may be silently reassigned in the database.

**How clients pick the next key:**

1. After connecting, the client receives the initial sync (`GET` records with their existing keys)
2. The client sends `CHECK` periodically and learns the current `LAST` value
3. When logging a new QSO, the client sets `FLDPRIMARYKEY = LAST + 1`

**Potential race condition problems:**
It is possible two clients could submit a log simultaneously.  Both clients would submit their logs with the same `FLDPRIMARYKEY`, and the server would re-broadcast as-is.  The question is what do the server and clients do to handle this situation?  If all clients don't handle this the same way, deletes and edits could get misapplied to the wrong records, causing data integrity issues.

**How I think N3FJP resolved this:**
> My belief as to how this is handled is based on exploiting TCP's guaranteed delivery order.
> Basically since the server rebroadcasts the ADD frames in the exact order they are received, and TCP guarantees all clients see those echoes in that same order, every client can apply identical renumbering and converge on the same corrected pk table.
> The key is that clients must not commit a record to local storage until the echo arrives, and must apply the received ADDs in the order they are received, ignoring what they sent them as.

> I've done a bunch of testing with a network proxy that logs and manipulates ADD / DELETE frames, and it seems to confirm this theory.  When two ADDs with the same `FLDPRIMARYKEY` arrive, the server accepts both and stores them under different keys, but echoes them both with the original key.  Clients that apply the echoes in order end up with a consistent view of the log, even though the echoed keys don't match the stored keys.

---

## Implementation Notes

- **Encoding:** All text over the wire is UTF-16-LE. On Windows, `iconv` or Node's
  `Buffer.toString('utf16le')` / `Buffer.from(str, 'utf16le')` handles this.
- **Frame reassembly:** TCP is a stream — a single `recv()` may contain partial frames or
  multiple frames. Buffer all incoming bytes; scan for `<BOR>`…`<EOR>` boundaries to extract
  complete records before processing.
- **OPEN has no EOR:** The two special no-EOR messages (`OPEN`, `CHECK`) still need the
  6-byte RECORD_TERMINATOR appended, just without `<EOR>` in the text portion.
- **TCP_NODELAY:** Set on the socket to prevent Nagle buffering from delaying the terminator bytes.
- **Station presence:** A client only appears in the N3FJP station list while actively sending
  BAMS heartbeats. Missing two heartbeat cycles (>60s) will cause the server to drop the station from its roster.
- **Station identity is tracked by `<STATION>` name, not by TCP connection:** A single TCP connection can send BAMS frames with different `<STATION>` values and the server will track each name as an independent station in the roster, broadcasting separate BAMS frames for each to all connected clients. One connection can therefore advertise as an arbitrary number of stations.

---

## Open Questions

| # | Question | Status |
|---|---|---|
| 2 | What does `<FLDSPCNUM>` actually represent? (Appears to hold pre-edit section in EDIT records) | Unconfirmed |
| 4 | Is `FLDPOINTS` calculated client-side or server-side? | Unconfirmed |
