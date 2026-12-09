# Pairing Discovery: Protocol and Sensor Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An unpaired `cs_sensor` keeps one `JOIN`, carrying a readable hint, on the
air for a 10-minute pairing window. The spec, the reference library (`csframe`,
`connectsensors` 0.5.0) and the vectors describe and check it.

**Architecture:**
- `JOIN` gets a clear, MIC-covered hint between header and ciphertext (02 section
  11.1), in `csframe` and in `sensor_core`'s frame layer.
- `sensor_core` opens a window at an unpaired boot, after a factory reset and on a
  press. Past the 08 section 5 retries it retransmits the same `JOIN` every 30–40 s
  until the window ends.
- `csframe`'s `UplinkCollector` answers a repeated `JOIN` for 10 minutes instead of
  3 times in 60 s.
- The Home Assistant side is a separate plan:
  `docs/superpowers/plans/2026-12-08-pairing-discovery-integration.md`.

**Tech Stack:**
- Python 3.13 and `cryptography`: `spec/tools/csframe.py`, the `connectsensors`
  package.
- C++17: `components/cs_sensor/sensor_core.{h,cpp}`, host-tested with
  `make -C tests/sensor_core` in WSL.
- ESPHome dev: glue and examples.

**Spec:** `docs/design/pairing-discovery.md`, sections 5.1, 5.2 and the 07 rules
in 5.3.

**Base:**
- Start after `client/heltecRC52` is merged to `main`.
- Branch `feature/pairing-discovery` from that `main`.
- Merge `design/pairing-discovery` into it first, for the design doc and these
  plans.
- The RC52 example and the LED triggers exist only after that merge.

## Global Constraints

**Hint:**
- `JOIN_HINT_MAX = 30` bytes.
- A `JOIN` is `56 + H` bytes. Every frame stays 23–86 bytes (02 section 3).
  `FRAME_MAX`, `MAX_FRAME` and every proxy are unchanged.
- `JOIN` layout:
  ```
  header(14) | hint_len(1) = H | hint(H) | ciphertext(33) | mic(8)
  ```
- `JOIN` associated data is `frame[0 : 15 + H]`. Every other type keeps
  `frame[0:14]`.
- Hint content:
  - The form is `PROFILE`, or `PROFILE` + `" "` + `label`.
  - The label is cut to fit 30 bytes.
  - Each label byte outside `0x20`–`0x7E` becomes `?`.
  - A profile longer than 30 bytes gives `H = 0`.
- **Receivers reject** a `JOIN` whose `hint_len > 30`, or whose length is not
  `15 + H + 1 + 8` or more.

**Window:**
- It lasts 10 minutes (`JOIN_WINDOW_US = 600000000`).
- After the 3 normal retries, the sensor retransmits every 30 s plus a random 0–10 s
  (`WINDOW_RETRY_BASE_US = 30000000`, `WINDOW_RETRY_JITTER_US = 10000000`).
- A press restarts the window. It retransmits now if the last transmission ended
  4 s or more ago (`PRESS_RETRANSMIT_GAP_US = 4000000`).
- A retry due after the window's end is not sent: the `JOIN` is undelivered.

**Server answers to `JOIN`:**
- Remembered for 10 minutes after the first copy (`JOIN_MEMORY_MS = 600000`).
- Answered again with no count cap, at least 4 s apart (`JOIN_ANSWER_GAP_MS = 4000`).
- The 3-in-60-s rule (`FRAME_MEMORY_MS`, `MAX_ANSWERS_AGAIN`) is unchanged for
  every other type.
- `JOIN_STALL_RETRANSMISSIONS` stays 3.

**Versions and naming:**
- The protocol stays version 1. `connectsensors.__version__` becomes `"0.5.0"`.
- The ESPHome option `pairing_window:` (how long the board stays awake after a
  reset) keeps its name and meaning. The new core window is called the "join
  window" in code, so the two are never confused.

**Commits:**
- No AI attribution: no "Claude", no `Co-Authored-By` naming a model.
- Push before asking the user to test on hardware.

**Commands** (CI runs these in `.github/workflows/tests.yml`):

```
python3 -I spec/tools/csframe.py verify spec/vectors
python3 -I spec/tools/csframe.py vectors spec/vectors && git diff --exit-code spec/vectors
python3 -I tests/spec/test_independent_crypto.py
python3 -I tests/esphome/check_transmitter_frames.py
make -C tests/sensor_core          # WSL
make -C tests/proxy_core           # WSL
tests/package/check.sh             # WSL, needs uv
```

## Review Focus

The five failure modes most likely to reach a user that no task's main tests
exercise. Each has its test in the named task.

1. **The window ends during a key exchange.** An answer accepted on the last
   retransmission is followed by a `k_session` computation that finishes after
   the window's end. Pairing must complete, not fail. Test in Task 6:
   `test_window_end_during_exchange`.
2. **A restart in the middle of a window.** The sensor must send a new `JOIN` with
   a new key pair and a higher `fcnt`, never a repeat of the old bytes. Test in
   Task 6: `test_window_restart_new_join`.
3. **A non-ASCII ESPHome label,** for example `Küche`. The hint must stay printable
   ASCII (`K??che`), identical in `csframe` and `sensor_core`. Tests in Task 1
   (`test_hint_non_ascii`) and Task 5 (vector `join_hint_non_ascii`).
4. **A malformed `JOIN` on the air:** `hint_len` of 31 or 255, or a frame shorter
   than the hint claims. `open_frame` must raise `ValueError`, and `join_hint_of`
   must return `None`, with no other exception. Test in Task 1:
   `test_malformed_hint`.
5. **Button mashing in a window.** Twenty presses 1 s apart must give
   transmissions at least 4 s apart, within the airtime budget. Test in Task 6:
   `test_press_mashing`.

---

### Task 1: `JOIN` hint in `csframe`

**Files:**
- Modify: `spec/tools/csframe.py` (constants near line 43; `seal` about line 168;
  `open_frame` about line 204; `SensorPairing.join` about line 443)
- Modify: `python/connectsensors/__init__.py` (import list and `__all__`)
- Modify: `tests/package/api_test.py` (the new names are importable)
- Create: `tests/spec/test_join_hint.py`. A plain script in the style of
  `test_independent_crypto.py`: asserts, a failure count, a non-zero exit.
- Modify: `.github/workflows/tests.yml`. Run
  `python3 -I tests/spec/test_join_hint.py` after the independent-crypto step.

**Interfaces:**
- Produces:
  - `JOIN_HINT_MAX: int = 30`
  - `join_hint(profile: str, label: str = "") -> bytes`
  - `seal(keys, ftype, ftag, fcnt, plaintext, hint: bytes = b"") -> bytes`.
    `hint` is only allowed for `T_JOIN`, where it is `len(hint) <= 30`. A
    `T_JOIN` always writes `hint_len`, even when it is 0.
  - `join_hint_of(frame: bytes) -> bytes | None`. Keyless. Returns the hint of a
    well-formed `JOIN`, and `None` for any other frame or a malformed one.
  - `open_frame(keys, frame)` opens the new `JOIN` layout.
  - `SensorPairing.join(fcnt: int, priv: bytes, hint: bytes = b"") -> bytes`

- [ ] **Step 1: Write the failing tests** in `tests/spec/test_join_hint.py`.

```python
def test_hint_format():
    assert join_hint("CS.CONTACT-1") == b"CS.CONTACT-1"
    assert join_hint("CS.CONTACT-1", "Front door") == b"CS.CONTACT-1 Front door"
    assert join_hint("ESPHOME", "x" * 40) == b"ESPHOME " + b"x" * 22   # cut to 30
    assert join_hint("A" * 31, "door") == b""                          # profile too long
    assert join_hint("ESPHOME", "") == b"ESPHOME"

def test_hint_non_ascii():
    assert join_hint("ESPHOME", "Küche") == b"ESPHOME K??che"          # UTF-8 bytes -> '?'

def test_join_round_trip():
    keys = keys_from(K_ROOT, DEV_EUI)            # vector inputs from frame-v1.json
    pt = bytes([UF_TIME_UNSURE]) + bytes(32)
    f = seal(keys, T_JOIN, bootstrap_tag(keys.k_dev_tag, 1), 1, pt, join_hint("CS.CONTACT-1", "Front door"))
    assert len(f) == 56 + 23 and f[14] == 23
    assert join_hint_of(f) == b"CS.CONTACT-1 Front door"
    assert open_frame(keys, f)[1] == pt
    g = bytearray(f); g[16] ^= 1                 # a changed hint byte fails the MIC
    raises(ValueError, open_frame, keys, bytes(g))
    assert seal(keys, T_JOIN, bootstrap_tag(keys.k_dev_tag, 1), 1, pt)[14] == 0

def test_malformed_hint():
    f = bytearray(<a valid JOIN with H = 0>)
    for bad in (31, 255):
        f[14] = bad
        assert join_hint_of(bytes(f)) is None
        raises(ValueError, open_frame, keys, bytes(f))
    short = <a valid JOIN with H = 10, cut to 15 + 10 + 8 bytes>
    assert join_hint_of(short) is None
    raises(ValueError, open_frame, keys, short)

def test_hint_only_on_join():
    raises(ValueError, seal, keys, T_DATA, tag8, 1, b"\x00", b"x")
    raises(ValueError, seal, keys, T_JOIN, tag8, 1, pt, b"x" * 31)
```

- [ ] **Step 2: Run them and watch them fail.**
  - Run: `python3 -I tests/spec/test_join_hint.py`
  - Expected: FAIL, `NameError` or `ImportError` for `join_hint`.
- [ ] **Step 3: Implement the interfaces above in `csframe.py`.**
  - `open_frame` checks `JOIN` structure before the MIC, and raises
    `ValueError("bad join hint")`.
  - `SensorPairing.join` passes `hint` through to `seal`.
  - Export the three new names from `connectsensors`.
- [ ] **Step 4: Run the tests and watch them pass.**
  - Run: `python3 -I tests/spec/test_join_hint.py`
  - Expected: PASS, 0 failures.
- [ ] **Step 5: Check the old vectors fail only where expected.**
  - Run: `python3 -I spec/tools/csframe.py verify spec/vectors`
  - Expected: only `JOIN` cases fail. The vectors are regenerated in Task 3.
  - Record this in the ledger, and don't commit red vectors.
- [ ] **Step 6: Commit.** Message: `csframe: a readable hint in JOIN (02 section 11.1)`.

### Task 2: `JOIN` answers for a pairing window in `UplinkCollector`

**Files:**
- Modify: `spec/tools/csframe.py`. Constants next to `FRAME_MEMORY_MS` (about line
  807), and `UplinkCollector.receive`.
- Test: `tests/spec/test_join_hint.py`. Add the cases below. The file now covers
  every `JOIN` rule.

**Interfaces:**
- Produces:
  - `JOIN_MEMORY_MS = 600_000`
  - `JOIN_ANSWER_GAP_MS = 4_000`
  - `UplinkCollector.receive(frame, arrived_ms, age_ms=0)` keeps its signature
    and return shape. For `T_JOIN`:
    - a frame is remembered for `JOIN_MEMORY_MS` after its first copy;
    - a `duplicate` is answered when the last answer was at least
      `JOIN_ANSWER_GAP_MS` ago, with no cap.
  - The per-frame list grows a slot for "last answered at". Frames are pruned by
    their type's memory.

- [ ] **Step 1: Write the failing tests.**

```python
def test_join_answered_through_window():
    c = UplinkCollector(0)
    j = <a JOIN frame, fcnt 1>
    assert c.receive(j, 0)["answer"] is True
    for t in range(1, 20):                       # every 30 s for ~10 minutes
        assert c.receive(j, t * 30_000)["answer"] is True
    assert c.receive(j, 600_001)["answer"] is False   # forgotten: a later copy is a replay

def test_join_answer_gap():
    c = UplinkCollector(0)
    c.receive(j, 0)
    assert c.receive(j, 2_100)["answer"] is False     # a new transmission, but under 4 s since the answer
    assert c.receive(j, 4_200)["answer"] is True

def test_other_types_keep_three_answers():
    # DATA_CONFIRMED: answered at 0, then 3 more times within 60 s, then never.
    answers = [c.receive(d, t)["answer"] for t in (0, 5_000, 15_000, 35_000, 50_000)]
    assert answers == [True, True, True, True, False]
```

- [ ] **Step 2: Run and watch them fail.**
  - Run: `python3 -I tests/spec/test_join_hint.py`
  - Expected: FAIL in `test_join_answered_through_window`, at about 90 s.
- [ ] **Step 3: Implement the constants and the `T_JOIN` branch in `receive`.**
  Export `JOIN_MEMORY_MS` and `JOIN_ANSWER_GAP_MS` from `connectsensors`, and add
  them to `api_test.py`. The integration uses `JOIN_MEMORY_MS`.
- [ ] **Step 4: Run and watch them pass.**
  - Run: `python3 -I tests/spec/test_join_hint.py`
  - Expected: PASS.
- [ ] **Step 5: Commit.** Message: `csframe: answer a repeated JOIN through a pairing window (07 section 4)`.

### Task 3: Vectors

**Files:**
- Modify: `spec/tools/csframe.py`:
  - frame vectors: `case("join", …)` about line 1386;
  - `join_vectors` about line 1627;
  - the server `retransmission` vectors;
  - `verify` for the new keys.
- Regenerate: `spec/vectors/*.json`
- Modify: `tests/spec/test_independent_crypto.py`. Its own AAD rule for `JOIN`,
  `frame[0:15+H]`, comes from 02 section 7, without importing `csframe`.
- Modify: `tests/esphome/check_transmitter_frames.py`, only if it builds `JOIN`
  itself.

**Interfaces:**
- Produces:
  - The `frame-v1.json` `join` case is sealed with hint
    `join_hint("CS.CONTACT-1", "Front door")`. Its `hint` field is in hex.
  - A new `frame-v1.json` list `join_hints`. Each entry is
    `{name, profile, label, hint, frame}`, with these four:
    - `join_hint_empty`: profile `"A"*31`;
    - `join_hint_profile`: `"CS.CONTACT-1"`, no label;
    - `join_hint_label`: `"ESPHOME"`, `"lora-door-rc52"`;
    - `join_hint_non_ascii`: `"ESPHOME"`, `"Küche"`.
  - `server-v1.json` `retransmission` gains two `JOIN` sequences:
    - one answered at 0, 30, 60 … 570 s and refused at 600.001 s;
    - one with a copy at 2.1 s refused for the gap.

- [ ] **Step 1: Make `verify` check the new keys.**
  - It checks every `join_hints` frame against `join_hint()` and `seal`.
  - It checks the `JOIN` retransmission sequences against `UplinkCollector`.
  - Run: `python3 -I spec/tools/csframe.py verify spec/vectors`
  - Expected: FAIL, missing `join_hints`.
- [ ] **Step 2: Regenerate.**
  - Run: `python3 -I spec/tools/csframe.py vectors spec/vectors`
  - Then: `python3 -I spec/tools/csframe.py verify spec/vectors`
  - Expected: PASS.
- [ ] **Step 3: Update `test_independent_crypto.py`.**
  - Run: `python3 -I tests/spec/test_independent_crypto.py`
  - Expected: FAIL before the AAD change, PASS after.
- [ ] **Step 4: Run the rest of the vector checks.**
  - Run: `python3 -I tests/esphome/check_transmitter_frames.py && make -C tests/proxy_core`
  - Expected: PASS. Proxies forward the larger `JOIN` unchanged.
- [ ] **Step 5: Commit.** Message: `Vectors: JOIN hints and JOIN retransmission answers`.

### Task 4: Spec text and package 0.5.0

**Files:**
- Modify `spec/02-frame-v1.md`:
  - section 2: a note that `JOIN` has its own layout;
  - section 7: the `JOIN` associated data;
  - section 11.1: layout, hint rules, receiver rules;
  - section 13: privacy note, from design section 6;
  - section 14: vector names.
- Modify `spec/04-pairing.md`:
  - section 4.3: the `UNPAIRED` and `JOINING` rows describe the window;
  - section 4.4 step 2: the `JOIN` carries the hint;
  - section 4.5: replace the last bullet with the window rule, and a press in
    `JOINING` restarts the window and may retransmit (design 5.1).
- Modify `spec/07-network-server.md`:
  - section 4 step 5 and section 4.3: the `JOIN` exception;
  - section 5.1: the stall wording;
  - section 11.1: the Add device flow with nearby entries and re-pair
    confirmation;
  - section 12: the replay row;
  - section 13: the vectors.
- Modify `spec/08-sensor-behavior.md`:
  - section 9 step 2: "If `UNPAIRED`: open a join window (04 section 4.5)";
  - section 11: window feedback.
- Modify `python/connectsensors/__init__.py`: `__version__ = "0.5.0"`.
- Modify `docs/design/pairing-discovery.md`: set the status to "accepted,
  implemented in the spec".

- [ ] **Step 1: Write the text.**
  - Normative words are MUST, SHOULD and MAY, as the specs use them now.
  - The window at an unpaired boot is SHOULD. A press is MUST, as today.
  - Use the exact values from Global Constraints.
- [ ] **Step 2: Check cross-references.**
  - Run: `grep -n "very first power-on\|after its very first" spec/*.md`
  - Expected: no matches.
  - Run: `grep -n "60 seconds ago" spec/07-network-server.md`
  - Expected: the text now names the `JOIN` exception next to it.
- [ ] **Step 3: Run the package check.**
  - Run: `tests/package/check.sh`
  - Expected: PASS, and the wheel is `connectsensors-0.5.0`.
- [ ] **Step 4: Commit.** Message: `Spec: join window and JOIN hint (02, 04, 07, 08); connectsensors 0.5.0`.

### Task 5: Hint in `sensor_core`'s frame layer

**Files:**
- Modify: `components/cs_sensor/sensor_core.h`:
  - constants near line 21;
  - `SensorConfig`;
  - `seal_frame` and `open_frame` declarations.
- Modify: `components/cs_sensor/sensor_core.cpp`:
  - `seal_frame` and `open_frame`;
  - `build_` `Purpose::JOIN`, about line 1217.
- Modify: `tests/sensor_core/gen_vectors.py`, to emit `join_hints` into
  `vectors.inc`.
- Modify: `tests/sensor_core/test_core.cpp`:
  - `test_frame_vectors`;
  - the `open_up` helper;
  - `Rig` config: `join_hint` = `"CS.CONTACT-1 Front door"`, so the core's
    `JOIN` equals `fv("join")`.

**Interfaces:**
- Produces:
  - `constexpr size_t JOIN_HINT_MAX = 30;`
  - `size_t make_join_hint(const char *profile, const char *label, uint8_t out[JOIN_HINT_MAX]);`
    Same rules as `csframe.join_hint`, including the `?` replacement.
  - `SensorConfig::join_hint[JOIN_HINT_MAX]` and `SensorConfig::join_hint_len`
    (`uint8_t`, default 0).
  - `seal_frame(..., uint8_t *out, size_t &out_len, const uint8_t *hint = nullptr, size_t hint_len = 0)`.
    It returns false for a hint on a non-`JOIN` type, or a hint over 30 bytes.
  - `open_frame` opens the `JOIN` layout and returns `BAD_FRAME` for a bad
    `hint_len`.

- [ ] **Step 1: Write the failing tests** in `test_frame_vectors`.

```cpp
for (const JoinHintVector &v : JOIN_HINT_VECTORS) {   // from gen_vectors.py
  uint8_t h[JOIN_HINT_MAX];
  size_t n = make_join_hint(v.profile, v.label, h);
  CHECK(hex(Bytes(h, h + n)) == v.hint);
  // sealed with the vector's key pair and fcnt, equal to v.frame
}
CHECK(<core's first JOIN after short_press> == fv("join").frame);   // existing check, new vector
// open_frame: hint_len 31 -> BAD_FRAME; a flipped hint byte -> BAD_MIC
```

- [ ] **Step 2: Run and watch them fail.**
  - Run: `make -C tests/sensor_core`
  - Expected: FAIL, compile error on `make_join_hint`.
- [ ] **Step 3: Implement the interfaces.**
  - `build_` passes `config_.join_hint` and `config_.join_hint_len` for
    `Purpose::JOIN`.
  - The JOIN buffer must hold `FRAME_MAX`. It already does.
- [ ] **Step 4: Run and watch them pass.**
  - Run: `make -C tests/sensor_core`
  - Expected: `0 failures`. Read the check count and record it in the ledger.
- [ ] **Step 5: Commit.** Message: `cs_sensor: JOIN hint in the core's frame layer`.

### Task 6: Join window in `sensor_core`

**Files:**
- Modify: `components/cs_sensor/sensor_core.h`:
  - constants next to `RETRY_BASE_US`, about line 306;
  - `SensorConfig`;
  - public accessor;
  - private members.
- Modify: `components/cs_sensor/sensor_core.cpp`:
  - `begin` (line 753);
  - `factory_reset` (line 969);
  - `short_press` (line 944);
  - retry scheduling (about line 1366);
  - `finish_undelivered_` (line 1396).
- Modify: `tests/sensor_core/test_core.cpp`:
  - new tests;
  - `Rig` sets `cfg.join_window_at_boot = false`, so existing tests keep an idle
    unpaired boot;
  - `test_join_unanswered` and `test_pairing_button_and_leave_mid_pairing` are
    updated to the window rules.

**Interfaces:**
- Produces:
  - `constexpr uint64_t JOIN_WINDOW_US = 600000000;`
  - `WINDOW_RETRY_BASE_US = 30000000`, `WINDOW_RETRY_JITTER_US = 10000000`,
    `PRESS_RETRANSMIT_GAP_US = 4000000`
  - `SensorConfig::join_window_at_boot` (`bool`, default `true`)
  - `bool SensorCore::join_window_open() const`
  - A private `void open_join_window_(uint64_t now)` with these rules:
    - in `UNPAIRED`: fresh key pair, `JOINING`, `want_join_`, `PAIRING_STARTED`.
      That is today's `short_press` `UNPAIRED` branch.
    - in `JOINING` with no exchange computing: restart the deadline. If in
      `WAIT_RETRY` and the last transmission ended at least
      `PRESS_RETRANSMIT_GAP_US` ago, `retry_at_us_ = now`. Emit
      `PAIRING_STARTED`.
    - in `JOINING` while `exchanging()`, or in `SESSION`: nothing.
- Retry rule for `Purpose::JOIN`, after `MAX_RETRIES`:
  - with the window open: `retry_at_us_ = now + WINDOW_RETRY_BASE_US + jitter(WINDOW_RETRY_JITTER_US)`;
  - else: `finish_undelivered_`.
  - At a retry's due time, a `JOIN` whose window has ended is not sent. It goes
    to `finish_undelivered_` (`PAIRING_FAILED`, `UNPAIRED`, key wiped).
- `begin()`: if `UNPAIRED` after `load_()` and `join_window_at_boot`, then
  `open_join_window_`. `resume()` never opens one.
- `factory_reset()`: ends with `open_join_window_`.

- [ ] **Step 1: Write the failing tests.**

```cpp
static void test_window_retransmits_until_end() {
  Rig rig; rig.boot(); rig.random.keys.push_back(unhex(V_SENSOR_EPHEMERAL_PRIVATE));
  rig.core->short_press();
  rig.run(599 * S);
  CHECK(rig.core->join_window_open() && rig.core->hold());
  rig.run(60 * S);
  size_t n = rig.radio.sent.size();
  CHECK(n >= 17 && n <= 22);
  for (const Tx &t : rig.radio.sent) CHECK(hex(t.frame) == fv("join").frame);
  CHECK(rig.core->state() == PairingState::UNPAIRED && rig.saw(SensorEvent::PAIRING_FAILED));
  CHECK(!rig.core->join_window_open() && !rig.core->hold());
  rig.run(3600 * S); CHECK(rig.radio.sent.size() == n);
}
static void test_window_at_boot();          // join_window_at_boot = true: a JOIN with no press, PAIRING_STARTED
static void test_no_window_when_paired();   // a paired reboot sends its boot uplink, never a JOIN
static void test_window_after_factory_reset();   // paired, factory_reset(): a JOIN follows, fcnt above the last
static void test_wake_opens_no_window();    // window ends, sleep_wake(): no transmission
static void test_press_restarts_window();   // a press at 300 s: a retransmission within 1 s, same bytes;
                                            // no PAIRING_FAILED at 610 s; it ends at about 900 s
static void test_press_mashing();           // 20 presses 1 s apart: consecutive transmissions >= 4 s apart
static void test_window_answer_pairs();     // answer the 6th transmission with fv("downlink_key_exchange"): pairs
static void test_window_end_during_exchange();   // answer accepted at about 595 s, k_session computed
                                                 // after 600 s: SESSION, then PAIRED, no PAIRING_FAILED
static void test_window_restart_new_join();      // reboot at 120 s, window at boot: a new JOIN,
                                                 // fcnt higher, bytes after 14 differ
```

- [ ] **Step 2: Run and watch them fail.**
  - Run: `make -C tests/sensor_core`
  - Expected: FAIL, compile error on `join_window_open`.
- [ ] **Step 3: Implement the interfaces.**
  - Track the end time of the latest transmission, if the core doesn't already.
  - Adjust the two existing tests:
    - `test_join_unanswered`: the window now keeps the `JOIN` going past 60 s.
      Assert the window behaviour.
    - `test_pairing_button_and_leave_mid_pairing`: a press in `JOINING` before
      the exchange restarts the window.
- [ ] **Step 4: Run and watch them pass.**
  - Run: `make -C tests/sensor_core`
  - Expected: `0 failures`, and the check count is above Task 5's.
- [ ] **Step 5: Commit.** Message: `cs_sensor: join window (04 section 4.5, 08 section 9)`.

### Task 7: ESPHome glue, examples and docs

**Files:**
- Modify: `components/cs_sensor/cs_sensor.cpp`, where `config_` is filled before
  `core_` is made (about line 771). Set the hint with `make_join_hint`:
  - the profile is `profile_`;
  - the label is `App.get_friendly_name()` if it isn't empty, else
    `App.get_name()`.
- Modify: `examples/sensor-heltec-rc52.yaml`. Limit `led_pairing` to 30 s: a
  repeat of 30 × (500 ms on, 500 ms off), not a forever loop. Each
  `on_pairing_started` restarts it.
- Modify: `components/cs_sensor/README.md`. Cover:
  - the join window;
  - the hint and its privacy;
  - that `pairing_window:` is the awake time after a reset, and that a join window
    keeps the board awake on its own, through `hold()`.
- Modify: `README.md` and `docs/DESIGN.md` status lines.

- [ ] **Step 1: Compile both examples** with the hint wired.
  - Run in WSL, as in the RC52 work:
    `bash tests/esphome/prepare.sh /tmp/cs-build examples/sensor-heltec-rc52.yaml`,
    then
    `~/.venvs/esphome-dev/bin/esphome compile /tmp/cs-build/sensor-heltec-rc52.yaml`.
  - Repeat for `examples/sensor-heltec-v3-deep-sleep.yaml`.
  - Expected: `Successfully compiled program.` for both.
- [ ] **Step 2: Validate the trigger test config.**
  - Run: `~/.venvs/esphome-dev/bin/esphome config /tmp/cs-build/sensor-triggers.yaml`
  - Expected: `Configuration is valid!`
- [ ] **Step 3: Run the whole suite once.** Every command in Global Constraints.
  - Expected: all PASS.
- [ ] **Step 4: Commit and push.**
  - Message: `cs_sensor: JOIN hint from the device name; docs for the join window`.
  - Push `feature/pairing-discovery`.
  - Hardware testing waits for the integration plan.
