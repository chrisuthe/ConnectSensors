# Pairing Discovery: Home Assistant Integration Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Home Assistant shows a nearby unpaired sensor, or a known sensor that
wants to pair again, as a notification and at the top of Add device. Pasting the
code, or confirming a re-pair, pairs it on the sensor's next `JOIN`.

**Architecture:**
- `NetworkServer` keeps in-memory entries for `JOIN`s it can't place.
- Each entry is a nearby device (hint only) or a re-pair request (a device whose
  keys it holds).
- Entries drive persistent notifications and a first step in
  `DeviceSubentryFlow`.
- Confirming a re-pair reopens pairing on the existing device, `PAIRED` included,
  so its subentry and entities are kept.

**Tech Stack:**
- Python 3.13 and Home Assistant.
- `pytest-homeassistant-custom-component`, and the repo's `tests/sim.py`
  (`SimProxy`, `SimSensor`).
- `connectsensors` 0.5.0.

**Spec:** `C:\CodeProjects\ConnectSensors\docs\design\pairing-discovery.md`,
sections 5.3, 5.4 and 6, with spec 07 as updated by the protocol plan.

**Working repo:** `C:\CodeProjects\connect-sensors-ha`, branch
`feature/pairing-discovery` from `main`.

**Depends on:** `connectsensors` 0.5.0, from
`docs/superpowers/plans/2026-12-08-pairing-discovery-protocol-and-sensor.md`.
- **Until it is on PyPI:** develop against the checkout. Add
  `[tool.uv.sources] connectsensors = { path = "../ConnectSensors", editable = true }`
  in `pyproject.toml`.
- **Before the PR:** remove that override and pin `connectsensors==0.5.0` in
  `pyproject.toml` and `manifest.json`.
- **Publishing the release** is the user's step.

## Global Constraints

**Entries:**
- An entry's identity is the `JOIN`'s tag + `fcnt`: `frame[2:14]`, as bytes.
- It expires 2 minutes after it was last heard (`NEARBY_EXPIRY = timedelta(minutes=2)`).
- At most 10 (`NEARBY_MAX = 10`). When full, the entry heard least recently is
  dropped.
- They live in memory only. None are restored after a restart.

**Where entries come from:**
- Only from local `JOIN`s. A federated `JOIN` never creates one, as before (09
  section 8).
- Identifying a frame as a known device counts toward `BOOTSTRAP_PER_MINUTE`
  (50).
- A `JOIN` that `cs.join_hint_of` rejects is counted as foreign. No entry.

**Known devices:**
- A device counts as known when it is not `pairing_open` and is one of: `PAIRED`,
  in `self.leaving`, `expired`, or `re_pair`.
- Its `JOIN` is a re-pair request only if `fcnt > device.last_fcnt`. Otherwise it
  is a replay, and is ignored.

**Notifications:**
- ID: `f"{DOMAIN}_nearby_{key.hex()}"`.
- Link: `/config/integrations/integration/connect_sensors`.
- The hint is escaped for markdown: every character outside `[A-Za-z0-9 .-]`
  becomes `\` + that character, or is dropped if it isn't printable.

**Re-pairing:**
- A re-pair of a `PAIRED` device keeps its subentry, device and entities.
- The new `JOIN` replaces the session when its exchange starts, as `_join` does
  today.

**Text:** strings go in `strings.json` and `translations/en.json`, never in code.

**Commits and testing:**
- No AI attribution.
- Push before asking the user to test.

**Verify:** `script/verify` (ruff, ruff format, mypy, pytest). Single file:
`uv run pytest tests/<file> -q`.

## Review Focus

1. **Home Assistant restarts while entries are showing.** Entries are in memory,
   so their notifications must not outlive them. Notifications are dismissed on
   unload, and setup dismisses any left over. Test in Task 4:
   `test_notifications_cleared_on_reload`.
2. **The picked entry expires while the Add device form is open.** Submitting a
   valid code must still create the device and wait for it. Test in Task 5:
   `test_picked_entry_expired`.
3. **A hint built to inject markdown or HTML,** such as
   `ESPHOME [x](http://e) <img>`. The notification and the flow placeholders show
   it literally. Test in Task 4: `test_hint_escaped`.
4. **Two proxies hear one `JOIN`.** There must be one entry, keeping the better
   signal. Test in Task 1: `test_two_proxies_one_entry`.
5. **A re-pair confirmed after the device paired another way, or was removed.**
   The flow aborts cleanly with `already_paired` or `device_removed`. Test in
   Task 5: `test_re_pair_confirm_stale`.

---

### Task 1: Nearby entries in `NetworkServer`

**Files:**
- Modify: `custom_components/connect_sensors/server.py`:
  - a new dataclass near `Reception` (line 199);
  - `NetworkServer.__init__` (line 644);
  - `_identify` (line 1638): the foreign branch;
  - `_tick` (line 974): expiry.
- Modify: `custom_components/connect_sensors/const.py` for the constants and
  `SIGNAL_NEARBY`.
- Create: `tests/test_discovery.py`
- Modify: `tests/sim.py`. `SimSensor.join(hint: bytes = b"")` passes the hint to
  `cs.SensorPairing.join`.

**Interfaces:**
- Produces:
  - A dataclass `NearbyDevice` with these fields:
    - `key: bytes`
    - `kind: str`, `"nearby"` or `"re_pair"`
    - `hint: bytes`
    - `dev_eui: str | None`, set for `"re_pair"` only
    - `proxy: str`
    - `rssi: float`, `snr: float`
    - `first_heard: datetime`, `last_heard: datetime`
    - `frame: bytes`
  - `NetworkServer.nearby: dict[bytes, NearbyDevice]`
  - `NetworkServer._heard_join(frame: bytes, h: cs.ParsedHeader, reception: Reception) -> None`.
    Called from `_uplink` when `_identify` returns `None` for a local `T_JOIN`.
    It needs the reception, so `_identify` gets a flag argument or its result is
    tested in `_uplink`: the builder picks one.
  - The `SIGNAL_NEARBY` dispatcher signal, sent on add, update and removal.
  - `NetworkServer.async_nearby() -> list[NearbyDevice]`, newest `last_heard`
    first.

- [ ] **Step 1: Write the failing tests** in `tests/test_discovery.py`, using
  `SimSensor` and a `SimSensor.join(hint=...)` that passes the hint to
  `cs.SensorPairing.join`.

```python
async def test_unknown_join_makes_entry(hass, loaded, proxy, other_sensor): ...
    # entry kind "nearby", hint b"ESPHOME lora-door-rc52", rssi and snr from the reception
async def test_retransmission_updates_entry(...): ...     # same bytes 30 s later: one entry, last_heard moved
async def test_entry_expires(...): ...                    # wall.advance(2 min + 1 s): gone, SIGNAL_NEARBY sent
async def test_entry_cap(...): ...                        # 11 sensors: 10 entries, the least recently heard dropped
async def test_bad_hint_no_entry(...): ...                # hint_len 31: no entry, foreign_frames + 1
async def test_two_proxies_one_entry(...): ...           # two SimProxy copies within 2 s: one entry, best snr
async def test_federated_join_no_entry(...): ...         # federated_uplink with a JOIN: no entry
```

- [ ] **Step 2: Run and watch them fail.**
  - Run: `uv run pytest tests/test_discovery.py -q`
  - Expected: FAIL, `AttributeError: nearby`.
- [ ] **Step 3: Implement the interfaces.**
- [ ] **Step 4: Run and watch them pass.**
  - Run: `uv run pytest tests/test_discovery.py -q`
  - Expected: PASS.
- [ ] **Step 5: Commit.** Message: `Keep nearby unpaired sensors heard by JOIN`.

### Task 2: Re-pair requests from known devices

**Files:**
- Modify: `server.py`. Replace `_expired_join` (line 1684) with
  `_known_join(frame, h) -> Device | None`. It covers the known-device set in
  Global Constraints, with the replay rule. The `expired_join_logged` behaviour
  goes.
- Modify: `tests/test_pairing.py`. `test_pairing_expires` now expects a re-pair
  entry, not the "ignored" log.
- Test: `tests/test_discovery.py`

**Interfaces:**
- Consumes: `NearbyDevice` and `nearby` from Task 1.
- Produces: an entry with `kind="re_pair"` and `dev_eui` set, and the hint from
  the frame.

- [ ] **Step 1: Write the failing tests.**

```python
async def test_factory_reset_device_asks_to_re_pair(...): ...
    # pair(sensor); sensor.pairing.factory_reset(); JOIN -> one "re_pair" entry for DEV_EUI, not answered
async def test_expired_device_asks_to_re_pair(...): ...    # deadline passed; JOIN -> "re_pair" entry
async def test_leaving_device_asks_to_re_pair(...): ...    # removed in HA (leaving record), JOIN -> "re_pair"
async def test_replayed_join_ignored(...): ...             # an old JOIN, fcnt <= last_fcnt: no entry
async def test_known_join_rate_limited(...): ...           # past 50 a minute: no entry, nothing tried
```

- [ ] **Step 2: Run and watch them fail.**
  - Run: `uv run pytest tests/test_discovery.py tests/test_pairing.py -q`
  - Expected: FAIL.
- [ ] **Step 3: Implement it.**
- [ ] **Step 4: Run and watch them pass.**
  - Run: `uv run pytest tests/test_discovery.py tests/test_pairing.py -q`
  - Expected: PASS.
- [ ] **Step 5: Commit.** Message: `Recognize a known sensor's JOIN as a re-pair request`.

### Task 3: Confirming a re-pair, and answers through the window

**Files:**
- Modify: `server.py`:
  - `async_start_pairing` (line 1069);
  - `Device.pairing_open` (line 474);
  - `_pairing_expired` (line 1059);
  - `_identify`'s `_identified` pruning: `JOIN` frames are kept for
    `cs.JOIN_MEMORY_MS`.
- Modify: `repairs.py`. `RePairRepairFlow` passes `re_pair_paired=True`.
- Test: `tests/test_pairing.py` and `tests/test_discovery.py`

**Interfaces:**
- Produces:
  - `NetworkServer.async_start_pairing(device: Device, *, re_pair_paired: bool = False) -> bool`.
    A `PAIRED` device is refused unless `re_pair_paired`. With it, the device
    gets `pairing_deadline = now + PAIRING_DEADLINE` and stays `PAIRED`.
  - `Device.pairing_open` is also true for a `PAIRED` device whose
    `pairing_deadline` is set and in the future.
  - `_pairing_expired` on a `PAIRED` device clears the deadline and does not set
    `expired`.
  - `NetworkServer.async_confirm_re_pair(key: bytes) -> str`. Returns `"started"`,
    `"gone"` (no such entry or device) or `"already_paired"` (the device is
    `PAIRED` and not asking). Removes the entry on `"started"`.

- [ ] **Step 1: Write the failing tests.**

```python
async def test_confirm_re_pair_pairs_paired_device(...): ...
    # paired; factory reset; JOIN -> entry; async_confirm_re_pair -> "started";
    # next JOIN retransmission answered; first session uplink -> PAIRED; same entity_ids as before
async def test_unconfirmed_re_pair_not_answered(...): ...  # without confirmation, the JOIN gets no downlink
async def test_old_session_until_new_join(...): ...        # confirmed, no JOIN yet: old-session uplinks still accepted
async def test_join_answered_after_90_s(...): ...           # code first; first KEY_EXCHANGE dropped by SimProxy;
                                                            # JOIN repeated at 30 s steps: answered at 90 s, same bytes
async def test_stall_keeps_answering(...): ...              # 3 SENT retransmissions -> stalled issue; the 4th still answered
```

- [ ] **Step 2: Run and watch them fail.**
  - Run: `uv run pytest tests/test_pairing.py tests/test_discovery.py -q`
  - Expected: FAIL.
- [ ] **Step 3: Implement it.**
- [ ] **Step 4: Run and watch them pass.**
  - Run: `uv run pytest tests/test_pairing.py tests/test_discovery.py -q`
  - Expected: PASS.
- [ ] **Step 5: Commit.** Message: `Re-pair a known sensor on confirmation; answer JOIN through its window`.

### Task 4: Notifications

**Files:**
- Modify: `server.py`. Create a notification on add, and dismiss it on removal,
  expiry, pairing and unload. Setup dismisses any `"{DOMAIN}_nearby_"`
  notifications left from before a restart: there are none to keep.
- Modify: `strings.json` and `translations/en.json`, under `"notifications"` or
  the integration's existing pattern for translated text.
- Test: `tests/test_discovery.py`

**Interfaces:**
- Consumes: `SIGNAL_NEARBY`, or direct calls in Task 1's add and remove paths.
- Produces:
  - Title "New Connect Sensors device nearby" or "\<name\> wants to pair again".
  - The message has the escaped hint and the integration link, as in Global
    Constraints.

- [ ] **Step 1: Write the failing tests.**

```python
async def test_notification_for_entry(...): ...       # persistent_notification state exists, with the hint text
async def test_notification_dismissed_on_expiry(...): ...
async def test_notification_dismissed_on_pairing(...): ...
async def test_notifications_cleared_on_reload(...): ...   # entry present, reload config entry: none left
async def test_hint_escaped(...): ...                 # hint "ESPHOME [x](http://e) <img>": no live link, no tag
```

- [ ] **Step 2: Run and watch them fail.**
- [ ] **Step 3: Implement it.**
- [ ] **Step 4: Run and watch them pass.**
  - Run: `uv run pytest tests/test_discovery.py -q`
  - Expected: PASS.
- [ ] **Step 5: Commit.** Message: `Notify about nearby and returning sensors`.

### Task 5: Add device flow

**Files:**
- Modify: `custom_components/connect_sensors/config_flow.py`, `DeviceSubentryFlow`
  (line 286).
- Modify: `strings.json` and `translations/en.json`: the new step IDs, the create
  descriptions, and the abort reasons.
- Modify: `server.py`.
- Test: `tests/test_config_flow.py`

**Interfaces:**
- Consumes:
  - `NetworkServer.async_nearby()`
  - `async_confirm_re_pair(key)`
  - `async_start_pairing(device, re_pair_paired=True)`
- Produces, as steps:
  - `async_step_user`. With no entries, it goes straight to `async_step_code`,
    which is today's form moved unchanged.
  - Otherwise it shows `step_id="pick"`: a `SelectSelector` whose options are each
    entry's `key.hex()` with a label, plus `"other"`.
    - Label: the friendly profile name from `profiles.py`, else the raw ID, then
      the label in parentheses, the age, and the signal. Re-pair entries show
      "\<name\> (paired), wants to pair again".
  - Choosing `"nearby"` or `"other"` leads to `code`.
  - Choosing `"re_pair"` leads to `step_id="confirm_re_pair"`, with placeholder
    `name`. On submit:
    - `async_confirm_re_pair`;
    - then abort with `re_pair_started`, `already_paired` or `device_removed`.
  - In `code`: a `dev_eui` that already has a subentry leads to
    `confirm_re_pair` for that device, in place of
    `async_abort(reason="already_configured")`. It uses
    `async_start_pairing(device, re_pair_paired=True)`.
  - `NetworkServer.match_nearby(code: dict[str, str], picked: bytes | None) -> str`
    returns `"matches"`, `"other_device"` (`picked` was given and doesn't match)
    or `"waiting"`. It only tries the code's root keys on each held frame
    (`cs.open_frame`). Nothing is built.
  - `_create()` passes `description=<that result>` to `async_create_entry`. The
    success dialog says one of:
    - "Code matches. It pairs on the device's next call, within 40 s, or press its
      button now."
    - "This code is for a different device. Waiting for that one: power it on or
      press its button."
    - "Waiting for the device: power it on or press its button."

- [ ] **Step 1: Write the failing tests.**

```python
async def test_add_device_lists_entries(...): ...     # entry present: "pick" step with it and "other"
async def test_add_device_no_entries(...): ...        # no entries: the "code" step, as before
async def test_pick_then_matching_code(...): ...      # create description "matches"; the next JOIN pairs
async def test_pick_then_other_code(...): ...         # create description "other_device"
async def test_picked_entry_expired(...): ...         # entry expires while the form is open: still created, "waiting"
async def test_code_of_paired_device_confirms(...): ...   # confirm_re_pair step; on yes, pairing open on PAIRED device
async def test_re_pair_entry_confirm(...): ...        # pick a re_pair entry, confirm: abort "re_pair_started"
async def test_re_pair_confirm_stale(...): ...        # device removed or already paired meanwhile: clean abort
```

- [ ] **Step 2: Run and watch them fail.**
  - Run: `uv run pytest tests/test_config_flow.py -q`
  - Expected: FAIL.
- [ ] **Step 3: Implement it.**
- [ ] **Step 4: Run and watch them pass.**
  - Run: `uv run pytest tests/test_config_flow.py -q`
  - Expected: PASS.
- [ ] **Step 5: Commit.** Message: `Add device lists nearby sensors and confirms re-pairing`.

### Task 6: Release prep and the hardware check

**Files:**
- Modify:
  - `pyproject.toml`, `manifest.json`: pin `connectsensors==0.5.0`, and remove
    the uv source override;
  - `manifest.json` version;
  - `CHANGELOG.md`;
  - `README.md`.
- No new tests.

- [ ] **Step 1: Run the whole check.**
  - Run: `script/verify`
  - Expected: ruff, format and mypy clean, and pytest all passed. Read and record
    the count.
- [ ] **Step 2: Commit and push** `feature/pairing-discovery`.
  - Message: `Pairing discovery: connectsensors 0.5.0`.
- [ ] **Step 3: Hardware check, with the user.** The RC52 runs
  protocol-plan firmware, and the V3 gateway is on `ha-dev`.
  - Remove the RC52 in Home Assistant, then reset it.
  - Expected: within about 1 minute, a "wants to pair again" notification.
  - Confirm it.
  - Expected: paired within about 40 s, with the same entities as before.
  - Then flash the RC52 with a new identity and power it on.
  - Expected: a "New Connect Sensors device nearby: ESPHome (lora-door-rc52)"
    notification.
  - Paste the code.
  - Expected: "Code matches", and the device is paired.
  - Record the times in the ledger.
