# Design note: pairing a sensor that is already on

Status: **accepted; in the spec** (02 section 11.1, 04 section 4.5, 07 sections 4
and 5.1, 08 section 9) and in `cs_sensor`. Where this note and the spec differ,
the spec wins.

## 1. Why

Today pairing has to happen in a fixed order (spec 04 section 4.4):

1. The user enters the device's pairing code in Home Assistant. The device is now
   `SCANNED` for 10 minutes.
2. Then the user presses the device's pairing button, and the device sends `JOIN`.

Done the other way round, nothing happens:
- The device's `JOIN` goes unanswered after its retries (about a minute).
- The server can't decrypt it and drops it as a foreign frame (`foreign_frames += 1`
  in the integration's `server.py`).
- The user sees nothing at all.

The user also has to handle two things in turn, the app and then the device, with
a deadline between them.

On hardware, we also hit a second trap with the Heltec RC52:
- The sensor was factory reset before it was removed in Home Assistant.
- Its `JOIN` was then refused, because the server still held it as `PAIRED`.
- The only ways out were to wait 48 hours or give the sensor a new identity.

What the user asked for:

> power up the device, see it on my HA Dashboard and click "Add this" and then
> perhaps have to press a button on the device

and, once we found that the server can't read anything in a `JOIN` before it has
the code:

> I'd like it to at least show the device and then ask to scan the QR code or
> enter/paste the key in

The user picked three pieces:
- **(2)** The re-pair confirmation that spec 04 section 4.4 step 1 already requires
  and the integration does not do.
- **(3)** A `JOIN` on first power-on, widened into a pairing window.
- **A clear hint inside the `JOIN`,** so the server can show *what* it heard
  before it has the code (option A in section 4).

## 2. What the user sees

**A new device, out of the box.**

```
1. Put batteries in the sensor.         Sensor: pairing window open, JOIN every ~30 s
2. HA notification:                     "New Connect Sensors device nearby:
                                         Door contact (lora-door-rc52)"
3. Click it -> Add device:              ( ) Door contact (lora-door-rc52), heard 12 s ago
                                        ( ) Another device
4. Paste the code (the phone's camera   "Code matches. Pairing on the device's next
   reads the QR code into text).         call (within 40 s), or press its button now."
5. Device appears with its entities.
```

**A device Home Assistant already knows** (it was factory reset, or its pairing
broke):

```
1. Reset the sensor (or power it on).   Sensor: pairing window open
2. HA notification:                     "Front door wants to pair again"
3. Add device lists it:                 ( ) Front door (paired), wants to pair again
4. Confirm. No code needed: HA has it.  Old pairing kept until the new one completes.
```

**Code first, as today.**

This still works unchanged. If the device is in its window, it pairs on its next
`JOIN`. If it isn't, the user presses its button.

## 3. Goals

**Goals:**
- A sensor that is on and unpaired can be seen in Home Assistant before the user
  has entered its code. The user can tell roughly what it is.
- The code and the device's power-on (or button press) can happen in either order.
  The user does not have to race a deadline.
- A device Home Assistant already holds a code for can be paired again with one
  confirmation. This covers the factory-reset trap above.
- A code that is entered for an already-paired device asks before re-pairing, as
  04 section 4.4 step 1 requires.

**Non-goals:**
- A list of known codes that pairs devices with no prompt at all, entered ahead of
  time or imported from ESPHome.
- BLE, Thread or Wi-Fi commissioning.
- Several owners for one device (Matter's multi-admin).
- Device attestation.

**Anti-goals.** Any of these would make the work a failure, even if it runs:
- **Pairing without the code.** Nothing here may let a device pair, or be paired,
  without the code. The exception is a device whose code the server already holds,
  and that one still needs the user's confirmation.
- **Federating `JOIN`.** It stays local-only (02 section 11.4).
- **Endless announcing.** A device that sits unpaired must not keep transmitting
  and drain its battery.
- **Cards that pile up or can be flooded.** A neighbour's sensors, or a hostile
  radio, must not leave a growing list of entries in Home Assistant.

## 4. Approaches

**A. A hint in the clear inside `JOIN` (chosen by the user).**
- How it works:
  - `JOIN` carries a short readable hint (profile and name) after the header.
  - The hint is covered by the MIC but not encrypted.
  - Before the code is entered, the server can show the hint. It can't verify it.
  - After the code is entered, the MIC proves the hint came from the device.
- Trade-offs:
  - Changes the `JOIN` layout (one frame type, 02 section 11.1).
  - Spends up to 31 of the frame's spare bytes.
  - Tells anyone listening what kind of device is pairing, and its name, for the
    length of the window.

**B. A separate unencrypted "hello" beacon next to `JOIN`.**
- Trade-offs:
  - Leaves `JOIN` alone, but adds a frame type, a second transmission schedule and
    a link between beacon and `JOIN` that the server has to infer.
  - A beacon can't be authenticated afterwards. Nothing ties it to the `JOIN`
    that the code later unlocks.
  - Rejected: it costs more airtime and gives a weaker hint than A.

**C. No hint: show "an unknown Connect Sensors device".**
- Trade-offs:
  - No spec change to the frame, only the pairing window.
  - With two devices nearby, the user can't tell the entries apart.
  - Rejected by the user ("at least show the device").

**For reference: how Matter does it.**
- The device advertises over BLE with its vendor and product IDs and a 12-bit
  discriminator, for up to 15 minutes.
- The user scans an 8-digit passcode.
- The two sides run a PAKE (SPAKE2+), check the device's attestation chain, then
  issue it an operational certificate.
- We already have the strong part: the pairing code holds a full 128-bit root key,
  so no PAKE is needed.
- What we lack is the advertisement. Approach A is our version of Matter's
  discriminator and IDs, plus a name. Matter shows no name.

## 5. Design

### 5.1 Pairing window (sensor)

A **pairing window** is a period of up to 10 minutes during which an unpaired
sensor keeps one `JOIN` on the air.

**It opens when:**
- the sensor boots `UNPAIRED`: a power-on or restart, but not a wake from sleep
  (08 section 9 defines the difference);
- a factory reset completes (04 section 6.2);
- the user gives a short press while `UNPAIRED`, which is today's trigger.

**In the window:**
- The sensor generates one ephemeral key pair and sends one `JOIN`, with a new
  `fcnt`, as 04 section 4.4 step 2 describes.
- It retransmits that `JOIN` as identical bytes (02 section 8.3):
  - first on the 08 section 5 schedule (4, 12 and 30 seconds, with jitter);
  - then every 30 s plus a random 0–10 s, until the `JOIN` is answered or the
    window ends.
- Retransmissions spend no counters, on either side. The server answers each one
  with its cached `KEY_EXCHANGE` byte for byte (04 section 4.2). So the window
  costs nothing in the protocol.
- **A short press** restarts the 10-minute countdown. If the last transmission
  was at least 4 s ago, the sensor retransmits now. This is the "press the button
  to say yes" from the user's request, as an accelerator, not a requirement. It
  never makes a new key pair, so it doesn't break 04 section 4.5's rule against
  restarting `JOIN`.
- **When the window ends unanswered,** the sensor erases the key pair and returns
  to `UNPAIRED`, keeping its root floor (as an unanswered `JOIN` does today).
  It then waits for a press.
- **Everything after `KEY_EXCHANGE` is unchanged:** `JOINING`, `SESSION`,
  `PAIRED` and the root floor rules all work as they do today.

**Airtime.** A window sends about 20 transmissions of at most 86 bytes. That is
well under 1% of an hour (08 section 4.4), and the budget rule still applies.

**Spec changes:**
- **04 section 4.3:** the `UNPAIRED` and `JOINING` rows describe the window.
- **04 section 4.5:** the last bullet ("MUST NOT send `JOIN` on its own … except
  … one `JOIN` after its very first power-on") becomes the window rule above. A
  short press in `JOINING`:
  - during the window: restarts the countdown and may retransmit;
  - outside the window: changes nothing, as today.
- **08 section 9 step 2:** "If `UNPAIRED`: open a pairing window."

### 5.2 The hint in `JOIN` (frame)

`JOIN` alone gets a clear hint between the header and the ciphertext:

```
Offset  Size  Field
0       1     magic      0xC5
1       1     ver_type   1 | 0x5
2       8     tag        bootstrap tag
10      4     fcnt
14      1     hint_len   H, 0 <= H <= 30
15      H     hint       ASCII, see below
15+H    33    ciphertext uflags | sensor_pub, unchanged
48+H    8     mic
```

**Associated data.** For `JOIN`, the CCM associated data is bytes `0 .. 14+H`:
the header, `hint_len` and `hint`. Other frame types are unchanged.

**Frame length.** A `JOIN` is `56 + H` bytes. Capping H at 30 keeps every frame
within 02 section 3's 23–86 bytes, so no proxy, radio buffer or `FRAME_MAX`
changes.

**Hint content:**
- The format is `PROFILE` or `PROFILE` + one space + `label`.
- `PROFILE` is the sensor's profile ID (03 section 9.1: `A-Z 0-9 . -`, so it never
  contains a space).
- `label` is printable ASCII (0x20–0x7E), for example the ESPHome device name.
- The sensor cuts the label to fit in 30 bytes.
- If the profile ID alone is longer than 30 bytes, the sensor sends `H = 0`. A
  profile cut short could name another profile.
- **Receivers MUST:**
  - discard a `JOIN` whose `hint_len` is over 30 or doesn't fit the frame;
  - treat the hint as unverified display text until a root key set verifies the
    MIC.

**Compatibility.** The layout changes in place:
- `JOIN` keeps type `0x5` and the protocol stays version 1.
- `connectsensors` takes a minor version bump.
- Firmware and integration must update together for pairing. Already-paired
  devices never send `JOIN`, so they don't notice.
- This is a call (section 7), justified because the protocol is pre-release and
  the only deployments are our own.

**Spec changes:**
- **02 section 2:** a note that `JOIN` has this layout.
- **02 section 7:** the associated data for `JOIN`.
- **02 section 11.1:** the layout and the hint rules.
- **02 section 13:** the privacy note (section 6 below).
- **Vectors:** `frame-v1.json` and `pairing-v1.json` regenerated, with one vector
  for each of these hints:
  - `H = 0`;
  - profile only;
  - profile and label;
  - a label cut to fit.

### 5.3 What the server does with a `JOIN` it can't place

The steps below cover a `JOIN` heard by one of the server's own proxies that matches
no `SCANNED` or `EXCHANGED` device (02 section 11.3). This is the frame that is
dropped today.

1. **Is it a device we already hold?**
   - The server tries the root key sets of every device it holds a code for that
     is not already waiting to be paired:
     - `PAIRED` devices;
     - leaving devices (04 section 6.1);
     - devices with a subentry whose `SCANNED` deadline expired, or that are
       marked `re_pair`.

     The last group means "enter the code, insert the batteries 15 minutes
     later" no longer fails. Today the integration only logs such a `JOIN`
     (`_expired_join`). It either derives each candidate's bootstrap tag from the
     frame's clear `fcnt`, or tries decryption.
   - This counts towards the same rate limit (11.3, 50 a minute).
   - On a match, the frame becomes a **re-pair request** for that device.
2. **Otherwise** it becomes a **nearby device**, with:
   - the hint;
   - the proxy that heard it and the signal (RSSI and SNR);
   - when it was first and last heard;
   - the frame bytes.

**Both kinds of entry:**
- **Identity:** an entry is identified by the `JOIN`'s tag and `fcnt`. A
  retransmission updates "last heard".
- **New `JOIN`:** a sensor that restarts sends a new `JOIN`, which makes a new
  entry. The old one expires.
- **Expiry:** an entry expires 2 minutes after it was last heard. That is three
  missed retransmissions, so it outlives a lost frame but not the window.
- **Cap:** at most 10 entries. When full, the entry heard least recently is
  dropped.
- **Storage:** entries live only in memory, and are lost on restart.

**When the user enters a code** (from an entry, or from the plain Add device form):
- The server parses it and enters `SCANNED`, as today.
- It also tries the new root key set on every held nearby-device frame.
- **On a match:**
  - Nothing is built from the held frame. The sensor's next retransmission
    (within 40 s, or at once after a press) is identified and answered as usual
    (04 section 4.4 step 3). One code path, at the cost of one repeat interval.
  - The form says the code matches and the device will pair on its next call.
- **No match:**
  - The form says it is waiting for the device ("power it on or press its
    button").
  - If the user picked an entry and the code isn't for it, the form says so. It
    then waits for the right device anyway, because the code, not the entry the
    user clicked, decides which device pairs.

**Re-pair requests: replay rule.** The server ignores a re-pair `JOIN` whose
`fcnt` is not above the last uplink counter it accepted from that device, as a
replay.

**Answering the window's retransmissions (spec 07).** Today a server stops
answering a retransmitted frame after 3 answers or 60 s (07 section 4 step 5,
`FRAME_MEMORY_MS` and `MAX_ANSWERS_AGAIN` in `csframe`). A window repeats one
`JOIN` for up to 10 minutes, so `JOIN` gets its own rules:
- **How long it is answered:**
  - A retransmission of the pending exchange's `JOIN` is answered with the
    cached `KEY_EXCHANGE` for as long as the pending exchange exists (04
    section 4.2). That is at most the 10-minute `SCANNED` deadline.
  - Answers stay at least 4 s apart.
- **Why this bound is safe:**
  - The replay cost is bounded by that deadline and by the proxies' airtime
    budgets.
  - The bytes are the cached ones, so a replay draws nothing new.
- **A held frame:** the frame of a nearby-device entry is kept for the entry's
  lifetime (2 minutes after it was last heard), not 60 s from its first copy.
  A code entered minutes after the device powered on can still match it.
- **Stall rule (07 section 5.1):** it keeps its count of 3 retransmissions after
  a `SENT` `KEY_EXCHANGE`.
  - A sensor that accepts `KEY_EXCHANGE` stops retransmitting at once. Three
    more copies still mean it didn't hear the answer or rejected it.
  - The text stops calling the third one "the sensor's last retry".
  - With the window schedule, a stall is flagged after about 1.5–2 minutes
    instead of about 45 s.
  - The server keeps answering after flagging it, so a sensor moved closer can
    still finish.

`server-v1.json`'s retransmission vectors gain `JOIN` cases for these rules.

**When the user confirms a re-pair request:**
- The server puts that device in `SCANNED` with the keys it already holds.
- It keeps the old record until the new pairing completes (04 section 4.4 steps 1
  and 6).
- The sensor's next retransmission is then identified and answered as in step 3.
- The device keeps its Home Assistant device and entities.

### 5.4 Home Assistant surfaces

**Not the "Discovered" card.**
- The integration is `single_config_entry`. Home Assistant aborts every
  discovery-started config flow with `single_instance_allowed` once an entry
  exists (`homeassistant/config_entries.py`, around lines 1530–1546, checked in
  the 2026-09-27 core checkout).
- Subentry flows have no discovered state in the frontend.

**Instead:**
- **A persistent notification for each entry:**
  - "New Connect Sensors device nearby: \<hint\>" or "\<name\> wants to pair again".
  - It links to the integration page.
  - It is dismissed automatically when the entry expires or pairs.
- **The Add device subentry flow (`DeviceSubentryFlow`):**
  - Its first step lists the current entries, newest first, with hint, age and
    signal, plus "Another device".
  - **A nearby device** leads to the code step: a text box for the pasted code.
    The user reads the QR code with their phone's camera and copies the text.
    No scanner in the form (section 7, call 12).
  - **A re-pair request** leads to a confirmation step.
  - **"Another device"** is today's code step.
  - With no entries, the list step is skipped.
- **The hint shown:**
  - The friendly profile name from `profiles.py` if the profile is known, else the
    raw ID.
  - Then the label in parentheses.
  - It is marked unverified ("reported by the device") until the code matches.

**The re-pair confirmation for a code** (04 section 4.4 step 1). Entering a code
whose `dev_eui` is `PAIRED`:
- Today it aborts with `already_configured` (`config_flow.py` around line 305).
- New: it asks "\<name\> is already paired. Pair it again? It keeps working on the
  old pairing until the new one completes."
- On yes it enters `SCANNED` with the old record kept, as in 5.3.
- `async_start_pairing` stops refusing `PAIRED` devices on this path.

## 6. Security and privacy

**The code is still the only key.**
- A nearby device can't pair without the code being entered.
- A re-pair request uses a code the server already holds, and only with the user's
  confirmation.
- Anyone who has the code can already pair the device today. This adds no new
  power: whoever holds the code can trigger the prompt, but the user still has to
  say yes.

**Spoofed entries.** Anyone with a LoRa radio can send `JOIN`s with any hint.
- The damage is bounded by:
  - the cap of 10;
  - the 2-minute expiry;
  - the existing limit of 50 bootstrap identifications a minute.
- The hint is labelled unverified.
- Entering a code for a spoofed entry does nothing: no frame can match.
- A flood of notifications is limited by the same cap.

**Re-pair request spoofing.** Only a sender who holds that device's root key can
make a re-pair request: the server must verify the MIC to call it one. That means
the code holder, the same as today.

**Privacy.** For up to 10 minutes after power-on or a press, anyone listening
learns that a device of this profile, with this label, is pairing nearby.
- The label is the owner's choice. ESPHome uses the device name.
- The DevEUI stays hidden, as before.
- The note goes in 02 section 13.

**Battery.** A window is bounded (10 minutes, about 20 transmissions). It opens
only at boot, factory reset or a press, never on a timer.

## 7. Calls I made

The user should check these:

1. **Window:** 10 minutes, the 08 section 5 retry schedule and then every 30–40 s.
   Matches the server's 10-minute `SCANNED` deadline and Matter's 15-minute
   window.
2. **When it opens:** at every unpaired boot (not only the very first), after a
   factory reset, and on a press. A press in a window restarts it and sends now.
   - **Why every boot:** "take the batteries out and put them back" then works as
     a retry.
   - **Why a factory reset:** it makes the reset trap go away.
3. **Hint:** the profile ID plus an optional label, at most 30 bytes. The 86-byte
   frame limit stays. A longer limit would touch every proxy.
4. **`JOIN`'s layout changes in place,** with no new frame type and no protocol
   version change, and a coordinated release.
5. **Home Assistant surface:** a notification and a list at the top of Add device,
   because the native Discovered card is unavailable to a single-entry
   integration.
6. **A device the server already holds keys for** is recognized from its `JOIN`
   and offered as a re-pair needing only a confirmation, no code.
7. **Entries:** 2-minute expiry, at most 10, in memory only.
8. **Immediate check:** a code entered while its device is in a window is matched
   against the held frame at once, so the form can say "code matches".
9. **`JOIN` answers:** a window's retransmissions are answered for as long as the
   pending exchange lives, at least 4 s apart. The 3-answer, 60-second rule
   stays for every other frame (spec 07 changes, section 5.3).
10. **Known devices include expired codes:** a device whose code was entered
    but not paired in time is also recognized, and offered as a confirm-only
    re-pair.
11. **Platforms and base:**
    - Built for both ESP32 and nRF52. The window logic lives in `sensor_core`,
      which is platform-free.
    - Implementation starts once `client/heltecRC52` (the nRF52 port, the RC52
      example and its LED triggers) is merged to `main`, and is based on that.
    - How boot is told from wake differs:
      - **nRF52:** keeps RAM through sleep, so a wake is never a boot.
      - **ESP32:** restarts the chip on wake.
12. **Paste only (the user chose this):** the code step stays a text box.
    - Home Assistant's subentry forms have no camera or scanner field.
    - A scanner outside the form, such as the companion app's tag scanner, would
      put the code on the event bus and in the logbook. 04 section 3.3 and 07
      section 11.6 forbid logging it.
    - Scanning inside Home Assistant would be a separate project.

## 8. Left to the builder

**Sensor:**
- How `cs_sensor` tells an unpaired boot from a wake on ESP32, where deep sleep
  restarts the chip. The sensor must not reopen a window at every wake (reset
  reason, or the existing retained state).
- Whether the ESP32 stays awake for the window, as it does in `JOINING` today.
- The `sensor_core` state for the window: a deadline next to `JOINING`, or a
  flag.
- The window's LED feedback in `examples/sensor-heltec-rc52.yaml`, so the example
  doesn't blink for 10 minutes. For example, blink for the first 30 s and on a
  press.
- Where the label comes from in ESPHome: `friendly_name` if set, else the node
  name.

**Server:**
- The structure that holds the entries, and the notification IDs.
- Whether the known-device check derives tags or tries decryption.
- Confirming that proxies (spec 06, the ESPHome gateway, `cs_proxy_envelope`) only
  check a frame's length and header, so the moved ciphertext passes through.
- The re-pair path in the integration's `server.py`: a `PAIRED` device that is
  also `SCANNED`, keeping its old session working until the new one verifies.

**Tests:**
- `sensor_core` host tests for the window.
- `csframe` vectors for the hint.
- Integration tests for each of these:
  - entries;
  - expiry;
  - the cap;
  - the immediate match;
  - the re-pair confirmation, both from a code and from a `JOIN`.
