# cs_sensor on the Heltec RC52-L62 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `cs_sensor` runs on nRF52 and a Heltec RC52-L62, running on power alone, pairs over LoRa with `ha-dev` through the existing Heltec V3 gateway.

**Architecture:** The ESPHome-free core gains two button-feedback events (host-tested). The ESPHome glue gains one generic trigger class for feedback, sleep and wake events, a feedback hold before sleep, and nRF52 handling of a sleep that returns. All board knowledge (pins, power rails, LED patterns) lives in `examples/sensor-heltec-rc52.yaml`, copied to the ESPHome dashboard folder and built on this PC.

**Tech Stack:** C++17 (ESPHome external component, Zephyr on nRF52840), ESPHome Python codegen, ESPHome `dev`, WSL Ubuntu for builds and host tests.

**Spec:** `docs/design/cs-sensor-heltec-rc52.md` (approved 2026-12-08). Read it first; section numbers below refer to it.

## Global Constraints

- Branch `client/heltecRC52`. Commits and PRs never mention Claude or any AI; no `Co-Authored-By` lines.
- `cs_sensor` keeps `cv.require_esphome_version(2026, 12, 0)`; build against ESPHome `dev`.
- ESP32 behaviour must not change: `examples/sensor-heltec-v3.yaml` and `examples/sensor-heltec-v3-deep-sleep.yaml` still validate and compile.
- No board pins or power rails in the component (spec section 2, anti-goals).
- Secrets (root key, pairing code) are never printed in logs, chat or commits.
- Back up any file in `W:\ESP-Home\config` before changing it; the dashboard container and its ESPHome version (2026.11.2) are not touched.
- Push the branch before every hardware test: the dashboard copy builds `github://chrisuthe/ConnectSensors@client/heltecRC52`.
- Host tests and ESPHome builds run in WSL Ubuntu (it has `g++` and `make`; Windows does not).

## Review Focus

1. **A wake that is not a pin edge** (USB, logger, scheduler calling `wake_loop_*`): the sensor must log the wake, run `on_wake`, re-plan and sleep again, never transmit spuriously. Test in Task 5 step "spurious wakes".
2. **The button pressed during the feedback hold, or held across a sleep decision:** `button_down_` already blocks sleep, and the feedback hold must never shorten an existing `awake_until_us_` (Task 2 uses `std::max`). Checked on hardware in Task 5 step 3.
3. **A confirmed uplink not caused by the button:** it must give no button feedback, or every heartbeat would blink. Test in Task 1 (`test_button_feedback`, third case).
4. **Factory reset (10 s hold) on nRF52:** the 2 s solid LED finishes before sleep and pairing works again after. Task 6 step 6.
5. **Cold boot on nRF52 gets the pairing window** (every nRF52 `setup()` is a cold start): without it a freshly flashed board could sleep before USER is pressed. Implemented in Task 3, checked in Task 5 step 1.

---

### Task 0: ESPHome `dev` in WSL

**Files:** none in the repo.

- [ ] **Step 1: Create the venv and install ESPHome dev at a pinned commit**

Run (WSL):
```bash
python3 -m venv ~/.venvs/esphome-dev
commit=$(git ls-remote https://github.com/esphome/esphome refs/heads/dev | cut -f1)
~/.venvs/esphome-dev/bin/pip install "esphome @ git+https://github.com/esphome/esphome@$commit"
~/.venvs/esphome-dev/bin/esphome version
```
Expected: `Version: 2026.12.0-dev` (or later). Record `$commit` in the PR description.

- [ ] **Step 2: Baseline: the existing sensor examples compile before any change**

Run (WSL, repo at `/mnt/c/CodeProjects/ConnectSensors`):
```bash
tests/esphome/prepare.sh /tmp/cs-build examples/sensor-heltec-v3.yaml examples/sensor-heltec-v3-deep-sleep.yaml
~/.venvs/esphome-dev/bin/esphome compile /tmp/cs-build/sensor-heltec-v3-deep-sleep.yaml
```
Expected: `SUCCESS`. If it fails, stop: the baseline is broken upstream, not by this work.

---

### Task 1: Core button-feedback events

**Files:**
- Modify: `components/cs_sensor/sensor_core.h` (`enum class SensorEvent`, `SensorCore` private members)
- Modify: `components/cs_sensor/sensor_core.cpp` (`short_press`, the answered and undelivered paths near the `UPLINK_ANSWERED` and `UPLINK_UNDELIVERED` emits)
- Test: `tests/sensor_core/test_core.cpp`

**Interfaces:**
- Produces: `SensorEvent::BUTTON_ANSWERED`, `SensorEvent::BUTTON_UNANSWERED`, appended at the end of the enum (after `COUNTER_EXHAUSTED`). Emitted right after `UPLINK_ANSWERED` / `UPLINK_UNDELIVERED` for the confirmed uplink a `short_press()` in `PAIRED` caused (spec 08 section 11; 04 section 4.5).

- [ ] **Step 1: Write the failing test `test_button_feedback()` and register it in `main()`**

```cpp
static void test_button_feedback() {
  {  // press while paired, answered in RX1
    Rig rig;
    Server server = pair_with_vectors(rig);
    size_t n = rig.radio.sent.size();
    rig.core->short_press();
    const Tx &t = rig.wait_tx(n + 1);
    CHECK(type_of(t) == T_DATA_CONFIRMED);
    CHECK(rig.in_rx1(t, server.downlink(fcnt_of(t), V_TIME + 100)) == DownlinkResult::ACCEPT);
    CHECK(rig.saw(SensorEvent::UPLINK_ANSWERED));
    CHECK(rig.saw(SensorEvent::BUTTON_ANSWERED));
    CHECK(!rig.saw(SensorEvent::BUTTON_UNANSWERED));
  }
  {  // press while paired, never answered
    Rig rig;
    pair_with_vectors(rig);
    rig.core->short_press();
    rig.run(50 * S);
    CHECK(rig.saw(SensorEvent::UPLINK_UNDELIVERED));
    CHECK(rig.saw(SensorEvent::BUTTON_UNANSWERED));
    CHECK(!rig.saw(SensorEvent::BUTTON_ANSWERED));
  }
  {  // a confirmed report not caused by the button gives no button feedback
    Rig rig;
    Server server = pair_with_vectors(rig);
    size_t n = rig.radio.sent.size();
    rig.core->report(true);
    const Tx &t = rig.wait_tx(n + 1);
    CHECK(rig.in_rx1(t, server.downlink(fcnt_of(t), V_TIME + 100)) == DownlinkResult::ACCEPT);
    CHECK(!rig.saw(SensorEvent::BUTTON_ANSWERED));
  }
  {  // a press while unpaired starts pairing, no button feedback
    Rig rig;
    rig.random.keys.push_back(Bytes(32, 0x33));
    rig.core->short_press();
    CHECK(rig.saw(SensorEvent::PAIRING_STARTED));
    rig.run(50 * S);
    CHECK(!rig.saw(SensorEvent::BUTTON_ANSWERED) && !rig.saw(SensorEvent::BUTTON_UNANSWERED));
  }
}
```
If `Rig`'s constructor needs arguments for an unpaired rig, copy the setup from `test_join_unanswered()`; keep the assertions.

- [ ] **Step 2: Run it to confirm it fails**

Run (WSL): `make -C tests/sensor_core`
Expected: compile error, `BUTTON_ANSWERED` is not a member of `SensorEvent`.

- [ ] **Step 3: Implement**

Add the two enum values. Add `bool press_pending_{false};` to `SensorCore`. In `short_press()`'s `PAIRED` case set `press_pending_ = true` before `report(true)`. Where `UPLINK_ANSWERED` is emitted, if `press_pending_`, clear it and emit `BUTTON_ANSWERED`; same for `UPLINK_UNDELIVERED` -> `BUTTON_UNANSWERED`. Clear `press_pending_` in `factory_reset()` and in the `LEAVE` path next to the `LEFT` emit, so a pending press never survives a reset or a leave.

- [ ] **Step 4: Run the tests to confirm they pass**

Run (WSL): `make -C tests/sensor_core`
Expected: all tests pass, no ASan/UBSan reports.

- [ ] **Step 5: Commit**

```bash
git add components/cs_sensor/sensor_core.h components/cs_sensor/sensor_core.cpp tests/sensor_core/test_core.cpp
git commit -m "cs_sensor: report whether a button press's uplink was answered"
```

---

### Task 2: Feedback triggers, sleep triggers and the feedback hold

**Files:**
- Modify: `components/cs_sensor/cs_sensor.h`, `components/cs_sensor/cs_sensor.cpp` (`on_event_`, `maybe_sleep_`)
- Modify: `components/cs_sensor/__init__.py` (schema, `to_code`)
- Create: `tests/esphome/sensor-triggers.yaml` (ESP32 config using every new trigger)
- Modify: `.github/workflows/tests.yml` (validate the new test config; `prepare.sh` already handles `tests/esphome/*.yaml`)

**Interfaces:**
- Consumes: `SensorEvent::BUTTON_ANSWERED`, `SensorEvent::BUTTON_UNANSWERED` (Task 1).
- Produces (C++, namespace `esphome::cs_sensor`):
  - `enum class GlueEvent : uint8_t { PAIRING_STARTED, PAIRED, PAIRING_FAILED, FACTORY_RESET, BUTTON_ANSWERED, BUTTON_UNANSWERED, SLEEP, WAKE };`
  - `void CSSensor::add_event_callback(std::function<void(GlueEvent)> &&cb);` backed by a `CallbackManager<void(GlueEvent)>`.
  - `class EventTrigger : public Trigger<> { public: EventTrigger(CSSensor *parent, GlueEvent which); };` fires when `which` is reported.
  - `static constexpr uint64_t FEEDBACK_HOLD_US = 4000000;` in `cs_sensor.cpp`.
- Produces (YAML, under `cs_sensor:`): `on_pairing_started`, `on_paired`, `on_pairing_failed`, `on_factory_reset`, `on_button_answered`, `on_button_unanswered`, `on_sleep`, `on_wake`. Each is a standard automation.

- [ ] **Step 1: Write `tests/esphome/sensor-triggers.yaml`**

Copy `examples/sensor-heltec-v3-deep-sleep.yaml`, keep its `external_components` line as `github://chrisuthe/ConnectSensors@main` (prepare.sh rewrites it), and add to `cs_sensor:` every trigger above, each with a `logger.log` action (for example `on_paired: - logger.log: "trigger paired"`).

- [ ] **Step 2: Validate to confirm it fails**

Run (WSL):
```bash
tests/esphome/prepare.sh /tmp/cs-build tests/esphome/sensor-triggers.yaml
~/.venvs/esphome-dev/bin/esphome config /tmp/cs-build/sensor-triggers.yaml
```
Expected: FAIL, `[on_paired] is an invalid option for [cs_sensor]`.

- [ ] **Step 3: Implement the schema and codegen in `__init__.py`**

Add the eight `CONF_ON_*` keys as `cv.Optional(...): automation.validate_automation({cv.GenerateID(CONF_TRIGGER_ID): cv.declare_id(EventTrigger)})`. In `to_code`, for each configured key: `trigger = cg.new_Pvariable(conf[CONF_TRIGGER_ID], var, GlueEvent.<NAME>)` then `await automation.build_automation(trigger, [], conf)`. Use one table mapping key to `GlueEvent` member so there is one loop, not eight blocks.

- [ ] **Step 4: Implement the C++**

- `on_event_`: keep every existing log line; additionally map `PAIRING_STARTED`, `PAIRED`, `PAIRING_FAILED`, `FACTORY_RESET`, `BUTTON_ANSWERED`, `BUTTON_UNANSWERED` to the `GlueEvent` of the same name, call the callbacks, then extend the hold: `this->awake_until_us_ = std::max(this->awake_until_us_, this->clock_.now_us() + FEEDBACK_HOLD_US)` and `enable_loop_soon_any_context()`. The hold only ever extends `awake_until_us_`.
- `maybe_sleep_`: after `this->radio_.stop_receive()` and before `set_sleep_duration`, report `GlueEvent::SLEEP`. (`WAKE` is reported in Task 3.)

- [ ] **Step 5: Validate and compile**

Run (WSL):
```bash
~/.venvs/esphome-dev/bin/esphome config /tmp/cs-build/sensor-triggers.yaml
~/.venvs/esphome-dev/bin/esphome compile /tmp/cs-build/sensor-triggers.yaml
tests/esphome/prepare.sh /tmp/cs-build examples/sensor-heltec-v3.yaml examples/sensor-heltec-v3-deep-sleep.yaml
~/.venvs/esphome-dev/bin/esphome compile /tmp/cs-build/sensor-heltec-v3-deep-sleep.yaml
```
Expected: all `SUCCESS`.

- [ ] **Step 6: Add the test config to CI validation**

In `tests.yml`'s `esphome-config` job, add `tests/esphome/sensor-triggers.yaml` to the `prepare.sh` line, and add it to the compile matrix as `name: sensor-triggers`.

- [ ] **Step 7: Commit**

```bash
git add components/cs_sensor tests/esphome/sensor-triggers.yaml .github/workflows/tests.yml
git commit -m "cs_sensor: triggers for pairing feedback, sleep and wake"
```

---

### Task 3: nRF52 platform support

**Files:**
- Modify: `components/cs_sensor/__init__.py` (platform gate)
- Modify: `components/cs_sensor/cs_sensor.cpp` (`setup()` deep-sleep block, `maybe_sleep_`, wall-clock functions if needed)
- Create: `tests/esphome/sensor-nrf52-min.yaml`

**Interfaces:**
- Consumes: `GlueEvent::WAKE` and the callbacks from Task 2.
- Produces: `cs_sensor` accepted on `esp32` and `nrf52`.

- [ ] **Step 1: Write `tests/esphome/sensor-nrf52-min.yaml`**

`nrf52:` with the board chosen in Task 4 step 1 (start with the generic nRF52840/Adafruit-bootloader board ESPHome offers), `spi` and `sx126x` on the RC52 pins from spec section 3 with `rf_switch: true`, `tcxo_voltage: 1_8V` and the US915 values from `examples/sensor-heltec-v3.yaml`, a `gpio` binary sensor on P1.10 as `pairing_button`, `deep_sleep` with no durations, and `cs_sensor` with `deep_sleep_id`. No power rails or LED: this is the platform test, not the example.

- [ ] **Step 2: Validate to confirm it fails**

Run (WSL): `tests/esphome/prepare.sh /tmp/cs-build tests/esphome/sensor-nrf52-min.yaml && ~/.venvs/esphome-dev/bin/esphome config /tmp/cs-build/sensor-nrf52-min.yaml`
Expected: FAIL, the `only_on_esp32` error.

- [ ] **Step 3: Implement**

- `__init__.py`: replace `cv.only_on_esp32` with `cv.only_on([PLATFORM_ESP32, PLATFORM_NRF52])` (import both from `esphome.const`); delete the "nRF52 (#38) ... lifts this" comment.
- `setup()`: in the deep-sleep block, the `#ifdef USE_ESP32` branch stays; add `#else` setting `this->awake_until_us_ = this->started_us_ + uint64_t(this->pairing_window_ms_) * 1000;` with a comment that every nRF52 `setup()` is a cold start.
- `maybe_sleep_`: after `this->deep_sleep_->begin_sleep(true);` add the nRF52 wake path under `#ifdef USE_ZEPHYR`: compute the slept time from `clock_.now_us()` before and after, `ESP_LOGI(TAG, "Woke after %" PRIu64 " s", ...)`, report `GlueEvent::WAKE`, `enable_loop_soon_any_context()`. On ESP32 the call does not return; leave a comment saying so.

- [ ] **Step 4: Validate and compile**

Run (WSL): `~/.venvs/esphome-dev/bin/esphome compile /tmp/cs-build/sensor-nrf52-min.yaml`
Expected: `SUCCESS`. A link error on `gettimeofday`/`settimeofday` means Zephyr lacks them: then implement `PlatformClock::unix_time`/`set_unix_time`/`rtc_us` for `USE_ZEPHYR` as an offset from `monotonic_us()` (store `unix_at_us_` and `unix_s_` when set; `unix_time` returns `unix_s_ + (monotonic_us() - unix_at_us_) / 1000000`, false until set) and compile again.

- [ ] **Step 5: ESP32 unchanged**

Run (WSL): compile `sensor-heltec-v3-deep-sleep.yaml` and `sensor-triggers.yaml` as in Task 2 step 5.
Expected: `SUCCESS`.

- [ ] **Step 6: Add the test config to CI** (validate line and compile matrix, `name: sensor-nrf52-min`). If the nRF52 compile needs more than the job's time, move it to its own weekly job and say why in the workflow comment.

- [ ] **Step 7: Commit**

```bash
git add components/cs_sensor tests/esphome/sensor-nrf52-min.yaml .github/workflows/tests.yml
git commit -m "cs_sensor: run on nRF52, where a timed sleep returns"
```

---

### Task 4: The RC52 example and the dashboard copy

**Files:**
- Create: `examples/sensor-heltec-rc52.yaml`
- Create (outside the repo): `W:\ESP-Home\config\cs-sensor-rc52.yaml`, new entry `cs_rc52_pairing_code` in `W:\ESP-Home\config\secrets.yaml`
- Modify: `.github/workflows/tests.yml` (compile matrix `name: sensor-heltec-rc52`)

**Interfaces:**
- Consumes: the triggers (Task 2), nRF52 support (Task 3).

- [ ] **Step 1: Pick the `nrf52:` board**

Put the RC52 in UF2 bootloader mode (double-tap reset; a USB drive appears) and read `INFO_UF2.TXT`. Choose the ESPHome `nrf52` board whose bootloader and SoftDevice layout match; record the file's `Model`/`Board-ID`/`SoftDevice` lines and the choice in the example's header. Use the same board in `tests/esphome/sensor-nrf52-min.yaml`.

- [ ] **Step 2: Write the example** (spec section 6.2), with these exact values:
- Outputs: `VFEM_CTRL` P0.16, `FEM_EN` P0.26, `ADC_Ctrl` P0.04, LED P0.15 (all active high).
- `on_boot` and `cs_sensor.on_wake`: `VFEM_CTRL` on, then `FEM_EN` on. `cs_sensor.on_sleep`: `FEM_EN` off, `VFEM_CTRL` off, `ADC_Ctrl` off, LED off.
- Battery: `adc` on P0.31, `multiply: 4.9`; a script turns `ADC_Ctrl` on, waits 10 ms, `component.update` the ADC, turns `ADC_Ctrl` off; run it from `on_boot` and `on_wake`. `battery_voltage` points at it.
- `pairing_button`: `gpio` P1.10, inverted, no internal pull-up (the board has one), `delayed_on_off: 20ms`.
- Contact: `gpio` P1.04, `pullup: true`, `device_class: door`, `kind: contact`, `confirmed: true`, channel 0, `delayed_on_off: 50ms`. Header comment: the internal pull-up draws about 250 µA while closed; bench use only.
- LED scripts (spec 08 section 11): `led_pairing` slow blink 500 ms on / 500 ms off until stopped; `led_paired` 3 x (100 on, 100 off); `led_failed` 1 x 1000 on; `led_answered` 1 x 100 on; `led_unanswered` 2 x (1000 on, 500 off); `led_reset` solid 2000. `on_pairing_started` starts `led_pairing`; `on_paired`, `on_pairing_failed`, `on_factory_reset` stop it first.
- `deep_sleep: id: sleeper` with no durations; `cs_sensor: deep_sleep_id: sleeper`, `pairing_code: !secret cs_rc52_pairing_code`, `region: US915`, `heartbeat: 60min`.
- `external_components: source: github://chrisuthe/ConnectSensors@main` in the repo copy (CI rewrites it).

- [ ] **Step 3: Validate and compile in CI's way**

Run (WSL): `tests/esphome/prepare.sh /tmp/cs-build examples/sensor-heltec-rc52.yaml` (add `cs_rc52_pairing_code` to `prepare.sh`'s dummy secrets: a pairing code for the CI dev_eui and root key, generated with `devtools/cs_pairing_code.py`), then `esphome compile /tmp/cs-build/sensor-heltec-rc52.yaml`.
Expected: `SUCCESS`; `esphome config` shows no warnings about pins used twice except those marked `allow_other_uses`.

- [ ] **Step 4: Generate the RC52's identity into the dashboard secrets**

Back up `W:\ESP-Home\config\secrets.yaml` as `secrets.yaml.bak-2026-12-08`. Generate a random 8-byte `dev_eui` and 16-byte root key with Python's `secrets`, turn them into a pairing code with `devtools/cs_pairing_code.py --dev-eui ... --root-key ...`, and append `cs_rc52_pairing_code: "<code>"` to `secrets.yaml`, all in one script that prints nothing secret. The user reads the code from `secrets.yaml` for `ha-dev`.

- [ ] **Step 5: Write the dashboard copy**

`W:\ESP-Home\config\cs-sensor-rc52.yaml` = the example with `source: github://chrisuthe/ConnectSensors@client/heltecRC52`. Diff it against the example: only that line differs.

- [ ] **Step 6: Add the CI compile entry, commit and push**

```bash
git add examples/sensor-heltec-rc52.yaml tests/esphome/prepare.sh tests/esphome/sensor-nrf52-min.yaml .github/workflows/tests.yml
git commit -m "Add an example sensor for the Heltec RC52-L62"
git push -u origin client/heltecRC52
```

---

### Task 5: Hardware bring-up on the RC52 (USB attached)

**Files:** possibly `examples/sensor-heltec-rc52.yaml` and its dashboard copy (fixes found here).

- [ ] **Step 1: Build from the dashboard copy and flash**

Run (WSL): copy `cs-sensor-rc52.yaml` and `secrets.yaml` from `W:\ESP-Home\config` into a private build dir (`~/cs-rc52`, mode 700), `esphome compile`, then flash from Windows by copying the built `.uf2` to the bootloader drive (double-tap reset). Record the exact commands in the example's header.
Expected: the board re-enumerates as the ESPHome app (COM port with `VID_2FE3`), and the log shows `cs_sensor` `Started, not paired`, `sx126x` set up, no `No working radio`, and no `Deep sleep for` line during the first 60 s (the pairing window).

- [ ] **Step 2: Front end and radio**

Press USER: log shows `Pairing: JOIN` and a transmission completes (`tx_complete_` without the "did not complete cleanly" warning); the Heltec V3 gateway's frame counter goes up by one. If no frame is heard, try `FEM_LNA_CTRL` (P1.07) driven high, then low, and keep what works; record the result in the example.

- [ ] **Step 3: LED and button patterns**

Check the slow blink during pairing and the factory-reset solid light (hold USER 10 s). Then, right after a feedback blink, press USER again and hold it 3 s: the log shows no `Deep sleep for` until it is released and the hold has run out. Expected as in Task 4 step 2.

- [ ] **Step 4: Early wake and spurious wakes**

Let it sleep (log `Deep sleep for N s`). Short P1.04 to GND: within 1 s the log shows `Woke after`, the contact change and an uplink. Then leave it untouched for 10 minutes and count `Woke after` lines that came with no pin change and no due heartbeat. Expected: none; any found are logged with their cause and fixed or written up as an issue before Task 6.

- [ ] **Step 5: Wall clock**

After the first answered uplink, the log shows the time was set (no `TIME_UNSURE` on the next uplink). Expected: yes.

- [ ] **Step 6: Commit and push any example fixes**

---

### Task 6: Pairing acceptance on power alone (spec section 7)

**Files:** none, unless a fix is needed (then back to the owning task).

The user performs the `ha-dev` steps; this machine cannot reach `ha-dev`.

- [ ] **Step 1:** Push is current; the RC52 runs the build from Task 5. Unplug USB data (USB charger or battery only).
- [ ] **Step 2:** User: `ha-dev` -> ConnectSensors -> **Add device**, the `cs_rc52_pairing_code` value from `secrets.yaml`.
- [ ] **Step 3:** Press USER. Expected: LED slow blink; *Pairing* goes *Waiting for button press* -> *Exchanging keys* -> *Paired*; LED 3 quick blinks.
- [ ] **Step 4:** Expected entities: contact and battery voltage. Short P1.04 to GND: the contact entity changes within a second, also from sleep.
- [ ] **Step 5:** Press USER while paired: one quick blink. Power the gateway off and press again: two long blinks after the retries (about 40 s).
- [ ] **Step 6:** Hold USER 10 s: solid 2 s; pair again through steps 2-3 (remove the device in `ha-dev` first, as the integration's README says).

---

### Task 7: Documentation and the issue

**Files:**
- Modify: `components/cs_sensor/README.md` ("nRF52" section; "Not done yet" list; triggers documented in the YAML reference)
- Modify: `docs/DESIGN.md` (the ESPHome-on-nRF52 paragraph: now running on the RC52)
- Modify: `README.md` (status line for the sensor: nRF52 on the RC52)
- Modify: `docs/design/cs-sensor-heltec-rc52.md` (status: implemented, with the PR number)

- [ ] **Step 1:** Write the README section: the sleep model (spec section 4), early wake through `gpio` binary sensors in interrupt mode, the triggers with one example each, and what is not measured yet (sleep and active current, battery life, whether Zephyr's GPIO interrupts use GPIOTE IN or PORT/SENSE and what that costs, flash wear from counter reservations, key-generation time if not logged in Task 5).
- [ ] **Step 2:** Update the other files as listed; keep the existing style (plain sentences, no marketing).
- [ ] **Step 3:** Commit, push, and post a comment on #38 summarising: board switched to the RC52, what works, what remains (current measurements, XIAO example).

```bash
git add components/cs_sensor/README.md docs/DESIGN.md README.md docs/design/cs-sensor-heltec-rc52.md
git commit -m "Document cs_sensor on nRF52 and the RC52"
git push
```
