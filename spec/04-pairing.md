# 04 - Pairing

Status: Draft
Version: 1.0-draft.2

This document defines the pairing code a sensor ships with, how a server and
sensor go from "never met" to "paired", and how a device leaves a network. The
frames involved are defined in 02.

## 1. Goals (informative)

- One scan and one button press.
- The pairing code is the only secret a user handles.
- A sensor paired a second time, for example after being sold, starts a session
  the previous owner cannot read, even if they kept the code. A factory reset
  before the new pairing erases the previous owner's keys from the device.
- Works with no internet connection.

## 2. Device identity material

Each sensor is provisioned, at manufacture or when flashed, with:

| Item | Size | Rules |
|---|---|---|
| `dev_eui` | 8 bytes | Unique. MAY be the MCU's or radio's EUI-64, or random. |
| `k_root` | 16 bytes | From a cryptographically secure RNG. Unique per device. |
| Region profile | name | The radio profile the firmware is built for (01). |
| Device profile | identifier | The model's profile (03 section 9). |

`k_root` MUST be stored where the sensor's firmware can read it but users cannot
read it over the air. It MUST NOT be changed by a factory reset.

## 3. Pairing code

### 3.1 Format

```
CS:1:<DEV_EUI>:<K_ROOT>:<REGION>:<PROFILE>:<CHECK>
```

| Field | Encoding |
|---|---|
| `CS` | Literal |
| `1` | Pairing code version |
| `DEV_EUI` | 16 uppercase hex digits |
| `K_ROOT` | 26 characters: RFC 4648 base32, uppercase, padding removed |
| `REGION` | Region profile name, for example `US915` |
| `PROFILE` | Device profile identifier (03 section 9.1) |
| `CHECK` | 4 uppercase hex digits: the first 2 bytes of SHA-256 over everything before the last `:` |

Example (the test vector key, never use it on a real device):

```
CS:1:C5C5000000000001:AAAQEAYEAUDAOCAJBIFQYDIOB4:US915:CS.CONTACT-1:C1FB
```

Every character is in the QR code alphanumeric set (`0-9 A-Z $%*+-./:` and
space), so the code fits a compact QR code at error correction level M. The
example (72 characters) fits version 4. A code with a 32-character profile
identifier is 92 characters, more than version 4 holds (90), and needs version 5
(up to 122).

### 3.2 Parsing

A server MUST:

1. Convert the input to uppercase and remove surrounding whitespace.
2. Reject it unless it has exactly 7 fields separated by `:` and starts with
   `CS`.
3. Reject an unknown version.
4. Reject it if `CHECK` does not match, with a message suggesting the user
   re-scan or re-type it.
5. Reject it if `DEV_EUI` is not 16 hex digits, `K_ROOT` is not 26 valid base32
   characters, or `PROFILE` is not a valid identifier.
6. Warn, and require confirmation, if `REGION` differs from the network's region.

The checksum catches typing mistakes. It gives no security.

### 3.3 Where the code goes

- The code is a credential. It SHOULD be printed inside the battery compartment
  or on an insert, not on the outside of the case.
- It MAY also be stored in an NFC tag as an NDEF text record with the same
  string.
- Servers MUST NOT log the code or `k_root`, and MUST store `k_root` only in
  their protected key storage.

## 4. Pairing procedure

### 4.1 Overview

```
User            Server                          Sensor
 | scan code ->   | device: SCANNED              |
 | press button ---------------------------------> |
 |                | <---- JOIN (root keys, bootstrap tag, sensor_pub)
 |                | KEY_EXCHANGE (root keys, server_pub) ---->
 |                | device: EXCHANGED            | derives k_session: SESSION
 |                | <---- HEARTBEAT_CONFIRMED (session keys, normal tag, DL_ACK)
 |                | device: PAIRED               |
 |                | DOWNLINK (session keys) ------------------>
 |                |                              | PAIRED
```

Both uplinks are confirmed, so each is retried until answered. On US915 the
exchange normally completes within 5 seconds. Pairing always goes through one of
the owner's own proxies: `JOIN` is never federated (02 section 11.4).

`SESSION` is a provisional state: the sensor has a session but treats it as
real only once the server has answered under it. That stops a sensor pairing to
a server that has given up on the exchange.

### 4.2 Server states per device

| State | Entered when | Leaves when |
|---|---|---|
| `SCANNED` | The user enters a valid pairing code | A `JOIN` from the device verifies, or 10 minutes pass (device discarded) |
| `EXCHANGED` | The server sends `KEY_EXCHANGE` | The first uplink under the pending exchange's `k_session` verifies (`PAIRED`), a `JOIN` with a new `sensor_pub` verifies (a new pending exchange, and `EXCHANGED` again), or 2 minutes pass (back to `SCANNED`, keeping the 10-minute deadline) |
| `PAIRED` | As above. The server answers that uplink (07 section 5), which completes pairing on the sensor | The device is removed (section 6) |

A device has at most one *pending exchange*: the `sensor_pub` of the `JOIN` it
answers, the `KEY_EXCHANGE` frame the server built for it, and the `k_session`
derived from it. The server keeps it while the device is `SCANNED` or
`EXCHANGED`, including after `EXCHANGED` times out back to `SCANNED`, and discards
it when the device is `PAIRED` or discarded.

- A `JOIN` whose `sensor_pub` equals the pending exchange's is a retransmission,
  because a sensor never reuses an ephemeral key (02 section 5.3). The server
  MUST answer it with the cached `KEY_EXCHANGE` frame, byte for byte: same root
  counter value, same `server_pub`, same `server_time`. It MUST NOT build a new
  frame, change `k_session` or reset any counter. The sensor may simply not have
  received the first answer, and resending the same bytes is not nonce reuse. A
  replayed `JOIN` therefore cannot knock a pairing in progress off its key.
- A `JOIN` with a different `sensor_pub` replaces the pending exchange with a new
  one, built with the next root counter value (02 section 8.4).

If the sensor keeps retransmitting a `JOIN` that has been answered, the exchange
has stalled; the server tells the user what to do (07 section 5.1).

The server marks the device `PAIRED` when the first session uplink verifies, not
when the sensor accepts the answer, which it cannot see. If every answer to that
uplink and its retries is lost, the sensor gives up (4.3) while the server shows
the device `PAIRED`. The device then goes silent, supervision reports it (07
section 8), and the user pairs it again (4.4, step 1).

### 4.3 Sensor states

| State | Behavior | Leaves when |
|---|---|---|
| `UNPAIRED` | No session. Sends `JOIN` in a join window: at boot, after a factory reset, or when the user presses the pairing button (section 4.5). | A join window opens (`JOINING`) |
| `JOINING` | Has sent `JOIN` and holds its ephemeral private key. After accepting `KEY_EXCHANGE`, derives `k_session` from it (4.4, step 4). | It has derived `k_session` (`SESSION`), the shared value is all zeros (`UNPAIRED`, 02 section 5.3), or its join window ends with the `JOIN` unanswered (`UNPAIRED`, section 4.4) |
| `SESSION` | Provisional. Has `k_session` and a clock set by `KEY_EXCHANGE`. Sends one confirmed uplink with normal tags (4.4, step 5). | It accepts a downlink under the session key set (`PAIRED`), or that uplink goes unanswered (`UNPAIRED`, below) |
| `PAIRED` | Has `k_session`. Normal operation (08). | It accepts `LEAVE` (`UNPAIRED`, section 6.1) |

A factory reset (section 6.2) returns the sensor to `UNPAIRED` from every state.
Every other return to `UNPAIRED` keeps the root floor and the uplink counter.

**Pairing fails in `SESSION`.** The sensor MUST erase `k_session` and return to
`UNPAIRED` when its first session uplink goes unanswered after its retries (08
section 5). It sends only that one uplink in `SESSION`, not counting retries.
The user then presses the button again, which starts over with a new key pair.
That uplink does not count as undelivered for 08 section 6, which applies to a
paired sensor.

An uplink and its retries take under a minute (08 section 5), so a sensor leaves
`SESSION` within about a minute. The server stops recognizing the pending
`k_session` when its `EXCHANGED` state times out after 2 minutes (section 4.2,
07 section 3), so a sensor still in `SESSION` by then gets no answer and fails as
above; a sensor never becomes `PAIRED` to a server that has given up.

**Deriving `k_session`.** The X25519 computation is the slowest thing a sensor
does, so it MAY spread it over time after accepting `KEY_EXCHANGE`, for example a
few milliseconds per pass of its main loop. Until `k_session` exists the sensor
stays in `JOINING`, and:

- the `JOIN` counts as answered, so it is not retransmitted and no further
  receive window opens for it. Any other downlink that arrives, including a
  retransmitted or different `KEY_EXCHANGE` or a `LEAVE`, is outside a window of
  its most recent uplink and is discarded (02 section 10.2);
- it sends nothing: the first session uplink needs `k_session`;
- a short press changes nothing (section 4.5), and a factory reset (section 6.2)
  abandons the computation and erases what it held;
- a restart returns it to `UNPAIRED` with the root floor kept, like any restart
  in `JOINING` (below).

**A downlink accepted in `SESSION`** makes the sensor `PAIRED` before it executes
the downlink's commands. A `LEAVE` in it is therefore executed as in `PAIRED`
(section 6.1).

**Restart.** Only `PAIRED` is kept across a restart (section 4.6). A sensor that
restarts in `JOINING` or `SESSION` MUST come back in `UNPAIRED`, keeping its root
floor; the ephemeral private key and any `k_session` from the unfinished pairing
are gone. The next `JOIN`, from the join window it opens at boot or after a
press, has a new `sensor_pub`, which
replaces the server's pending exchange (section 4.2).

### 4.4 Steps

1. **Scan.** The user enters the code in the server (for example, scanning it
   with the Home Assistant companion app). The server parses it (3.2), derives
   the root key set (02 section 5.1) and puts the device in `SCANNED`. If a
   device with that `dev_eui` is already paired, the server MUST ask the user
   whether to re-pair it, and on confirmation keep the old record until the new
   pairing completes.
2. **JOIN.** The sensor opens a join window (4.5): at boot, after a factory
   reset, or when the user presses its pairing button, within range of one of
   the owner's proxies. It generates a fresh X25519 key pair, sends `JOIN` (02
   section 11.1) with its hint, under its root key set with its bootstrap tag,
   and enters `JOINING`. Steps 1 and 2 may happen in either order: the `JOIN`
   repeats through the window until the server, holding the code, answers it. It keeps its root floor (02 section 8.4): only a factory reset
   clears it.
3. **KEY_EXCHANGE.** The server identifies the frame by trying the root key sets
   of `SCANNED` and `EXCHANGED` devices (02 section 11.3). It generates its own
   ephemeral key pair, derives `k_session` (02 section 5.3), and answers with a
   `DOWNLINK` under the root key set, the `JOIN`'s tag, the next value of the
   device's root downlink counter, `reply_to` = the `JOIN`'s `fcnt`, containing
   `KEY_EXCHANGE`. It keeps its ephemeral private key only until `k_session` is
   derived, and the frame and `k_session` as the pending exchange (4.2). It adds
   the normal tags of the pending `k_session` to its tag table (07 section 3). The
   session downlink counter for the new `k_session` starts at 1. A retransmitted
   `JOIN` is answered as in 4.2.
4. **Provisional session.** The sensor accepts the downlink (02 section 10.2),
   which requires its counter to be above the root floor, stores that counter
   as the new root floor (4.6), and sets its clock to the downlink's
   `server_time`. Only then does it derive `k_session`, which may take several
   passes of its main loop (4.3). Once `k_session` exists it erases its
   ephemeral private key, sets its session floor to 0, switches to the session
   key set, and enters `SESSION`. An all-zero shared value instead abandons the
   exchange (02 section 5.3): the sensor erases the ephemeral key pair and
   returns to `UNPAIRED`, keeping the new root floor.
5. **First session uplink.** The sensor sends a `HEARTBEAT_CONFIRMED` with its
   full state (03 section 5) under the session key set, with the normal tag of
   its current epoch and `DL_ACK` set, because `KEY_EXCHANGE` was a command.
   Without a clock, which does not happen right after `KEY_EXCHANGE`, it would be
   a `SYNC` (08 section 3.2).
6. **Server `PAIRED`.** The server identifies the uplink through its tag table
   and verifies it under the pending exchange's `k_session`. It marks the device
   `PAIRED`, discards the pending exchange and any old record kept in step 1,
   creates its entities, and answers the uplink (07 section 5). The uplink's
   `DL_ACK` acknowledges `KEY_EXCHANGE` (07 section 7).
7. **Sensor `PAIRED`.** The sensor accepts the answer (02 section 10.2), the
   first downlink under the session key set, enters `PAIRED`, and executes any
   commands in it. A state change that arrived during pairing goes out next.

Retries and timeouts within each step follow the confirmed-uplink rules in 08.
If the sensor's join window ends with its `JOIN` unanswered, it MUST discard the
ephemeral key pair and return to `UNPAIRED`. If it gets no answer to the first
session uplink, pairing fails as in 4.3. Pressing the button again starts over
with a new key pair.

### 4.5 Pairing button

- A short press while `UNPAIRED` opens a join window (below).
- A short press while `PAIRED` SHOULD send a `DATA_CONFIRMED` with the current
  state, so the user can test range without disturbing anything.
- A short press while `JOINING` whose `JOIN` is still unanswered restarts the
  join window's 10 minutes and, if its last transmission ended at least 4 seconds
  earlier, retransmits the `JOIN` at once (02 section 8.3). It MUST NOT generate
  a new key pair or send a new `JOIN`.
- A short press while `JOINING` after `KEY_EXCHANGE` was accepted, or while
  `SESSION`, MUST NOT send a frame or change the pairing state. Pairing is
  already under way and ends on its own (section 4.3), after which a press starts
  over. Restarting `JOIN` instead would discard an exchange that may be about to
  complete and spend a root counter value on the server (02 section 8.4) for
  every press.
- Holding the button for 10 seconds is a factory reset (section 6.2), in every
  state. The sensor MUST carry out the reset when the 10 seconds have passed,
  while the button is still held, and SHOULD confirm it (08 section 11) so the
  user knows to let go. A press released earlier is not a reset.
- A sensor MUST NOT send `JOIN` outside a join window.

**Join window.** A sensor in `UNPAIRED` opens a join window:

- SHOULD at boot (08 section 9). A wake from sleep that is not a boot does not
  open one.
- SHOULD when a factory reset completes (section 6.2).
- MUST on a short press.

In a window the sensor generates one key pair and sends one `JOIN` (4.4, step 2).
It retransmits that `JOIN` as identical bytes (02 section 8.3): first on the 08
section 5 schedule, then every 30 seconds plus a random 0-10 seconds, until the
`JOIN` is answered or the window ends, 10 minutes after it opened or after the
press that last restarted it. A retry due after the window has ended is not sent,
and the `JOIN` is then unanswered (4.4). Retransmissions use no counter value on
either side, and the server answers each with its cached `KEY_EXCHANGE` (4.2,
07 section 5.1).

The window lets the user enter the code before or after the sensor is powered:
the server can show a `JOIN` it cannot yet read by its hint (02 section 11.1) and
answer it once the code is entered. It is as long as the server's `SCANNED`
deadline (4.2), and opens only at boot, at a reset or on a press, so a sensor
left unpaired does not keep transmitting.

10 seconds is long enough that a short press, a press held while fitting the
batteries or mounting the device, or a child playing with it does not erase the
pairing by accident, and short enough to do on purpose without a tool. A device
whose only button is hard to hold that long MAY use another physical gesture
(for example holding the button while inserting the batteries), but the reset
MUST need physical access: no command or frame can trigger it.

### 4.6 Persistence

The sensor:

- MUST write its new root floor to non-volatile storage when it accepts
  `KEY_EXCHANGE`, before it derives `k_session` from it and so before the first
  session uplink (step 5). A `KEY_EXCHANGE` whose floor cannot be written is not
  acted on: pairing fails and the sensor returns to `UNPAIRED`;
- MUST write `k_session`, the `PAIRED` state and its session floor to
  non-volatile storage when it accepts the answer in step 7, before it sends
  another uplink. It does not store `k_session` before then: a provisional
  session does not survive a restart (4.3);
- MUST NOT write the ephemeral private key to non-volatile storage at all.

The server MUST persist the root counter reservation (02 section 8.4) and the
pending exchange (4.2) before sending `KEY_EXCHANGE` in step 3, so that a
restart cannot make it answer a retransmitted `JOIN` with a different frame. It
MUST persist `k_session` and the device record as `PAIRED` before answering in
step 6.

## 5. Proxies during pairing (informative)

Proxies forward `JOIN` and the first session uplink like any other uplink and
transmit the answers like any other downlink. `JOIN` is never federated (02
section 11.4), so pairing works only with at least one of the owner's own
proxies within range of the sensor. Users can pair a sensor next to a proxy and
then install it anywhere a proxy, their own or a federated one, hears it.

## 6. Leaving a network

### 6.1 Removal by the owner

When the user removes a device in the server:

1. If the device is reachable, the server queues `LEAVE` and sends it in reply
   to the device's next uplink.
2. The sensor, on accepting `LEAVE`, erases `k_session`, returns to
   `UNPAIRED`, and sends nothing more until its button is pressed. It first
   acknowledges it in one final `HEARTBEAT` (08 section 8). A downlink accepted
   in `SESSION` makes the sensor `PAIRED` first (4.3), so this covers it too.
3. The server deletes the device record when an uplink acknowledges `LEAVE`
   with `DL_ACK` (07 section 7), or after 48 hours, whichever comes first. The user MAY
   delete it immediately; the sensor then keeps sending frames that nobody reads
   until it is reset.

`LEAVE` does not clear the sensor's root floor, and deleting the record does not
clear the server's root downlink counter for the device (02 section 8.4), so the
same server can pair the device again without a factory reset.

### 6.2 Factory reset on the device

A factory reset (the 10-second hold of 4.5) returns the sensor to `UNPAIRED`. It
MUST erase:

- `k_session`, and any ephemeral private key held while `JOINING`;
- the root floor and the session floor (02 section 8.4);
- all other pairing state and user settings, such as the heartbeat interval and
  values set by application commands.

It MUST NOT erase `dev_eui`, `k_root`, or the uplink counter reservation (02
section 8.2). The old server sees the device go silent and raises its
supervision alarm (07) until the user removes it.

Erasing the keys is also a privacy property: once reset, the device holds
nothing of its previous owner's network. In particular `k_session` is gone, so
whoever gets the device next cannot extract it to read the device's earlier
traffic or recognize its earlier tags.

Clearing the root floor is what lets a different server pair the device: its
root downlink counter starts again at 1 (02 section 8.4). The cost, reuse of root
nonce values across servers, is accepted in 02 section 13.1.

### 6.3 Changing owners

A change of owner REQUIRES a factory reset (6.2) before the new owner pairs the
device. The reset erases the previous owner's keys (6.2) and clears the root
floor, without which the sensor would reject the new server's `KEY_EXCHANGE`
(its root counter starts below the floor). A new server that sees the exchange
stall prompts the user to do the reset (07 section 5.1). Settings do not carry
over: the new owner's server or device profile sets them.

The previous owner SHOULD remove the device from their server first (6.1). The
new owner then scans the same pairing code and pairs normally. The new session is
independent of the old one. The previous owner, if they still hold the code,
cannot read the new session passively, but could try to interfere actively
during the pairing (02 section 13). A new owner who wants to rule that out
re-flashes the device with a new `k_root` and a new pairing code.

The same applies when the owner's own server loses its state, for example Home
Assistant reinstalled, or restored from a backup older than the last pairing:
its root downlink counter has rolled back, and the sensor needs a factory reset
before it pairs again.

## 7. Re-keying

There is no network key to rotate (02 section 5.2): tags derive from each
device's own key set, so nothing shared between devices could link them. v1 has
no remote re-key either. To renew a device's `k_session`, the owner pairs it
again (section 4.4, step 1), with a button press near one of their proxies.

## 8. Security considerations

| Concern | Handling |
|---|---|
| Someone sees the pairing code | They can attempt an active attack during a future pairing, nothing more (02 section 13). Keep the code inside the case. |
| Someone records the pairing exchange | Without the ephemeral private keys they cannot derive `k_session`, even with `k_root`. |
| Rogue `JOIN` frames | Only devices in `SCANNED` or `EXCHANGED` are tried, so an attacker needs a code the user has just scanned. Bootstrap processing is rate-limited (02 section 11.3). |
| Remote pairing attacks by someone holding `k_root` | `JOIN` is never federated (02 section 11.4): an attacker must be in radio range during the pairing |
| A server that has given up on the exchange | The sensor stays provisional until a session downlink is accepted, and gives up if its first session uplink goes unanswered (4.3) |
| Replayed `KEY_EXCHANGE` | Rejected by `reply_to` binding and the root floor (02 section 10.2). |
| Nonce reuse under `k_root` | The server's root downlink counter never resets, and a retransmitted `JOIN` gets the identical frame (4.2). Reuse across servers after a factory reset is accepted (02 section 13.1). |
| Replayed `JOIN` | While the exchange is pending, it draws the identical frame and changes nothing (4.2). Otherwise it is not answered (07 section 4, step 5). |
| Previous owner's keys on a sold device | Erased by the factory reset a change of owner requires (6.2, 6.3). |
| Pairing to the wrong network | The user scans a specific code; a sensor only accepts a `KEY_EXCHANGE` answering its own `JOIN` under its own `k_root`. |
| Ephemeral key left in storage | Forbidden (4.6). |

## 9. Test vectors

- `vectors/pairing-v1.json`: pairing codes that MUST parse, with their fields,
  including lowercase and surrounding whitespace (section 3.2 step 1), and codes
  that MUST be rejected, with the reason and the step of section 3.2: wrong field
  count or prefix (2), version (3), checksum (4), and each malformed field (5).
  Every code rejected at step 5 has a correct checksum. `region_check` gives the
  step 6 warning for a code parsed on a network of another region.
- `vectors/pairing-v1.json` (`root_floor`): a sensor's root floor across a
  re-pairing with the same server, a `KEY_EXCHANGE` from a server whose counter
  rolled back (discarded), a replayed one (discarded), and a factory reset after
  which a new server's root downlink 1 is accepted.
- `vectors/pairing-v1.json` (`provisional`): the sensor's states through a
  pairing that completes (`SESSION`, a session downlink answering another `fcnt`
  discarded, then `PAIRED`), a `LEAVE`, and a second pairing whose first session
  uplink goes unanswered (back to `UNPAIRED`, root floor kept).
- `vectors/server-v1.json` (`join`): a server answering `JOIN`: retransmissions
  answered with the identical frame and `k_session`, the stall flagged on the
  last retry, and new `sensor_pub` values and re-pairing taking the next root
  counter value.
- `vectors/frame-v1.json`: the complete pairing from `JOIN` to the first session
  downlink, with fixed ephemeral keys so the frames are reproducible.
