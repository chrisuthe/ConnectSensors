# Design note: `cs_sensor` on nRF52, first board Heltec RC52-L62

Status: **implemented** (2026-12-08) on branch `client/heltecRC52`, on top of the
earlier port in `chrisuthe/task/run-cs-sensor-on-nrf52-and-flash-the-heltec-rc52`;
paired over LoRa on power alone with `ha-dev`. Part of #38 (sensor firmware phase 3)
in the #39 epic. The approved draft follows unchanged.

## 1. Why

#38 puts `cs_sensor` on a battery nRF52840. It was written for the Seeed XIAO
nRF52840 + Wio-SX1262 kit; the board on the bench is a **Heltec RadioCore
RC52-L62** instead, so the RC52 becomes the first nRF52 board and the XIAO a later
second example.

The goal of this round is practical: a real RC52 sensor, with its config kept in
the ESPHome dashboard's folder, that pairs **over LoRa alone**. Once flashed it runs on USB power or its
battery with no data connection and no Wi-Fi, like a sensor in the field. Pairing
goes through a Heltec V3 gateway (`cs_proxy`) to the Home Assistant dev instance at
`ha-dev.home.chrisuthe.com` running `connect-sensors-ha`.

## 2. Goals, non-goals, anti-goals

Goals:
- `cs_sensor` builds and runs on nRF52 (Zephyr): lift the ESP32-only restriction.
- Timed sleep on nRF52 works with `cs_sensor`'s sleep logic, and a contact or button
  edge ends the sleep at once.
- The RC52's front end and battery divider are powered only while awake.
- The board shows pairing progress on its LED (spec 08 section 11), because nothing
  else shows it once the data cable is gone.
- `examples/sensor-heltec-rc52.yaml` in the repository, and a copy wired to this
  branch in the ESPHome dashboard folder `W:\ESP-Home\config`
  (`\\truenas\DockerConfigs\ESP-Home\config`).
- Pairing practised end to end: press USER on the RC52, `ha-dev` shows *Paired*,
  entities appear.

Non-goals for this round:
- The XIAO example (later, same code).
- Changes to ESPHome upstream. Anything worth upstreaming becomes an upstream
  candidate issue, like #107-#111.
- EU868, channel activity detection, firmware updates.
- Use of the RC52's optional TFT, GPS or sensor headers.

Anti-goals (a failure even if it "works"):
- Breaking the ESP32 sensor or its deep sleep: the Heltec V3 examples must build and
  behave as before.
- Board knowledge (pins, power rails) inside the component. It belongs in YAML.
- Leaving the front end, divider or LED powered in sleep.
- A sensor that only pairs while a USB data cable is attached.

## 3. Hardware: RC52-L62

Sources: Heltec's RC52 pin map
(`wiki.heltec.org/.../radio_core_series/pin_comparison`), the schematic
`RC52-L62_V1.0.pdf`, and Meshtastic's board definition
`variants/nrf52840/heltec_rc52/variant.h` (develop). All three agree where they
overlap.

| Function | Pin | Notes |
|---|---|---|
| SX1262 NSS / MISO / MOSI / SCK | P0.13 / P0.14 / P0.22 / P0.25 | |
| SX1262 BUSY / DIO1 / RESET | P0.24 / P0.11 / P1.00 | |
| RF switch | DIO2 | `rf_switch: true` |
| TCXO | DIO3, 1.8 V | `tcxo_voltage: 1_8V` |
| Front-end regulator enable (`VFEM_CTRL`) | P0.16 | TLV75733 LDO, 100k pull-down: off by default |
| Front-end enable (`FEM_EN`) | P0.26 | |
| Front-end LNA control | P1.07 | Meshtastic does not drive it; behaviour to be measured |
| Battery divider enable (`ADC_Ctrl`) | P0.04 | **High = on** (NPN driving a P-MOSFET); 390k/100k, multiplier 4.9 |
| Battery sense (`ADC_IN`) | P0.31 / AIN7 | |
| USER button | P1.10 | External pull-up, active low |
| LED | P0.15 | Active high |
| Free header GPIO | P1.04, P1.06, P1.02, P1.01, P0.20, P0.28 and others | The earlier probe build used P1.04 and P1.06 |

Charger: LGS4056 from USB-C. Heltec quotes a sleep current "as low as 7 µA", which
is above spec 08's ~4 µA budget before our firmware adds anything.

## 4. How nRF52 sleep differs from ESP32

ESPHome dev's `deep_sleep` on Zephyr with a `sleep_duration` is not a deep sleep: it
is `wakeable_delay()` (a `k_sem_take` with a timeout, fed to the watchdog every
second) inside `begin_sleep()`. RAM, the clock and every component survive, no
teardown runs, and **`begin_sleep()` returns** when the wait ends. Without a
duration it is System OFF, which reboots on wake and has no timer, so heartbeats are
impossible: not used.

Two consequences for `cs_sensor`:
- **No warm-state snapshot is needed.** `CS_SENSOR_WARM_STATE` (RTC memory) stays
  ESP32-only. On nRF52 every `setup()` is a cold start.
- **`maybe_sleep_()` must expect to return.** Today it ends in `begin_sleep(true)`,
  which never returns on ESP32. On nRF52 the code after it runs on wake.

**Early wake comes from ESPHome already.** A `gpio` binary sensor in interrupt mode
(the default) calls `enable_loop_soon_any_context()` from its ISR, which calls
`wake_loop_any_context()`, which gives the semaphore `wakeable_delay()` waits on.
`deep_sleep` then logs "Woken up by another thread" and returns. So the contact and
the USER button end a timed sleep with no extra code, as long as both are `gpio`
binary sensors in interrupt mode. Any other `wake_loop_*` caller ends it too, so
spurious wakes must be watched for (section 8).

## 5. Approaches

1. **In ConnectSensors (picked).** The component handles nRF52's returning sleep and
   gains triggers around sleep and for user feedback; the RC52 YAML uses them for the
   board's power rails and LED. Works on ESPHome dev today; nothing blocks on
   upstream review.
2. **Upstream in ESPHome.** Make `deep_sleep`'s `wakeup_pin` end a timed sleep on
   Zephyr and add before-sleep and after-wake triggers to `deep_sleep`. Cleaner for
   everyone, but #38 would wait on upstream review and the example would build only
   on a fork until then. Kept as a later upstream candidate.

Ruled out: System OFF (no timer wake, reboots), and an own pin interrupt in
`cs_sensor` (the finding in section 4 makes it unnecessary; revisit only if the
built-in wake fails on hardware).

## 6. Design

### 6.1 Component (`components/cs_sensor/`)

- **Platform gate:** replace `cv.only_on_esp32` with ESP32 or nRF52. The 64-bit
  clock already has a Zephyr branch; `random_bytes()` is the hardware TRNG; the
  crypto is platform-free.
- **Includes:** the ESP32 headers (`esp_attr.h`, `esp_sleep.h`, `esp_random.h`, ...)
  are already under `USE_ESP32`; check every other ESP32-only call is too
  (`esp_reset_reason`, `esp_fill_random`, `RTC_NOINIT_ATTR`).
- **Wall clock:** `PlatformClock::rtc_us()`, `unix_time()` and `set_unix_time()` use
  `gettimeofday`/`settimeofday`. Confirm they work on Zephyr's libc (they need
  `CONFIG_POSIX_CLOCK` or similar); otherwise keep the Unix time as an offset from
  `monotonic_us()`, which runs through the nRF52's timed sleep.
- **Sleep that returns:** after `begin_sleep(true)` returns, `maybe_sleep_()` runs a
  wake path: fire `on_wake`, log "Woke after N s", and let the loop carry on (the
  radio is woken by the next send or receive as today). The ESP32 path is unchanged.
- **Triggers** (ESPHome automations, `Trigger<>`):
  - `on_sleep`: fired after the radio is put to sleep (its SPI command needs the
    board powered as it is) and just before `begin_sleep()`; on ESP32 too.
  - `on_wake`: fired after a timed sleep returns (nRF52 only; on ESP32 a wake is a
    boot and `on_boot` already covers it).
  - Feedback, from `SensorEvent` and the button: `on_pairing_started`, `on_paired`,
    `on_pairing_failed`, `on_factory_reset`, and for a button press while paired
    `on_button_answered` and `on_button_unanswered` (the answer to the confirmed
    uplink the press sent; spec 08 section 11 uses it as a range test).
  - The device must stay awake for the patterns. Pairing already holds it awake,
    but with no pairing window on an nRF52 wake and `MIN_SLEEP_US` at 3 s, the
    button blinks and the 2 s factory-reset pattern would be cut short. So each
    feedback event extends `awake_until_us_` by a short feedback hold (about 3 s)
    before `on_sleep` may run. (Builder's call, from the review.)
- **README:** a "nRF52" section (sleep model, early wake, what is not measured yet),
  and remove nRF52 from "Not done yet" where done.

### 6.2 Example `examples/sensor-heltec-rc52.yaml`

- `nrf52:` with the board ESPHome uses for a generic nRF52840 with the Adafruit
  bootloader (the builder picks the right one and records why).
- `spi`, `sx126x` on the pins in section 3, the US915 profile values from
  `sensor-heltec-v3.yaml`.
- Outputs for `VFEM_CTRL`, `FEM_EN`, `ADC_Ctrl` and the LED.
- Power: front end on in `on_boot` and `on_wake` (regulator first, then `FEM_EN`),
  off in `on_sleep` (`FEM_EN` first). LNA control as measured (section 8).
- Battery: `adc` on P0.31, multiply 4.9; divider switched on only around a reading,
  off before sleep. `battery_voltage` in `cs_sensor`.
- USER as `pairing_button` (`gpio`, inverted, interrupt mode).
- One contact reading: a `gpio` binary sensor on P1.04 with the internal pull-up
  (a wire or reed switch to GND), `kind: contact`, confirmed. The internal pull-up
  (about 13 kΩ) draws roughly 250 µA while the contact is closed, far over the sleep
  budget: fine for a bench wire, and said in the example's header. A real door
  sensor needs an external high-value pull-up or a normally-open arrangement.
- LED patterns from spec 08 section 11 as scripts driven by the feedback triggers.
- `deep_sleep` with no durations; `cs_sensor` decides.
- Logger on USB CDC for bench work; it must not stop the sensor running on power
  alone.

### 6.3 Configs in `W:\ESP-Home\config`, built on this PC

The dashboard runs ESPHome 2026.11.2 (from its build records), but `cs_sensor`
requires 2026.12, which until its release means ESPHome `dev`. Decided: **build and
flash on this PC** with a separate ESPHome `dev` install (its own Python venv, so
the PC's ESPHome 2026.5.3 and the dashboard stay untouched), reading the YAML
straight from `W:\ESP-Home\config`. The dashboard keeps showing the files; it
builds them once it runs 2026.12.0 or later. The dashboard's container is not
changed.

- `cs-sensor-rc52.yaml`: the example with `external_components` pointing at
  `github://chrisuthe/ConnectSensors@client/heltecRC52`. The branch must be pushed
  before each test, so a build always matches what is on GitHub. While iterating on
  the component, a local `source: { type: local, path: ... }` override may be used
  on this PC; the committed and dashboard copies always use the branch.
- No gateway config is needed: a Heltec V3 already runs `cs_proxy` and is
  connected to `ha-dev`, and a second Heltec V3 is already paired there as a sensor.
  This round does not reflash either. The paired V3 sensor is the reference: the
  RC52 should behave the same in `ha-dev`.
- New secrets in the dashboard's `secrets.yaml`: the RC52's identity (`dev_eui` and
  root key, or one pairing code). Never printed in logs, chat or commits.
- Back up any existing file before changing it.

### 6.4 Flashing

Built and flashed from this PC over USB with the `dev` install (section 6.3),
through the board's bootloader: UF2 drag-and-drop or DFU over serial. The
bootloader's `INFO_UF2.TXT` (double-tap reset) tells which. The builder
records which works for the RC52 in the example's header. After that the board runs
on power only.

### 6.5 CI

Add the RC52 example to the ESPHome dev compile job if the nRF52 toolchain fits the
job's time (`esphome/.github/actions/cache-sdk-nrf` shows how upstream caches it);
otherwise a separate weekly nRF52 job.

## 7. Pairing test (acceptance)

Prerequisites, already in place: `connect-sensors-ha` on `ha-dev` with its
network, a Heltec V3 gateway connected to it, and a Heltec V3 sensor paired through
it. The user does the steps in `ha-dev`'s UI (this machine's Home Assistant access
is the production instance, not `ha-dev`).

1. Flash the RC52 once over USB; unplug data (charger or battery only).
2. `ha-dev`: **Add device**, type the RC52's `CS:1:...` pairing code.
3. Press USER. LED slow-blinks; *Pairing* goes *Waiting for button press* ->
   *Exchanging keys* -> *Paired*; LED blinks 3 times.
4. Entities appear (contact, battery). Shorting P1.04 to GND changes the contact
   within a second, including from sleep.
5. A USER press while paired: one quick blink when answered.
6. Hold USER 10 s: factory reset, LED solid 2 s; pairing again works.

## 8. Risks to retire on hardware

- `sx126x` at runtime on nRF52 (not in ESPHome's nRF52 test matrix). The probe build
  already set up SPI on this board.
- **Spurious early wakes:** anything calling `wake_loop_*` (USB, logger, scheduler)
  ends the sleep. Log each wake's cause during bench work.
- **GPIO interrupt current:** the reed switch and USER each keep a GPIOTE IN
  channel during timed sleep. Measure the cost with a current meter (#38).
  To compare with PORT/SENSE, set their bits in `gpio1`'s `sense-edge-mask`.
- Front-end LNA control (P1.07): RX with it high and low.
- Sleep current, active current, battery-life estimate against spec 08 section 10:
  need a current meter (not on the bench yet); recorded later in #38.
- Flash wear from counter reservations under Zephyr settings.
- Ed25519 key generation time on nRF52 (`cs_sensor` logs each job's time).

## 9. Left to the builder

The nRF52 board name for `nrf52:`, trigger names if ESPHome conventions suggest
better ones, the LED scripts, the wall-clock fix if `gettimeofday` falls short, the
flashing method, and the CI placement. Everything else above is decided.
