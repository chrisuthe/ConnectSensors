# `cs_sensor`: ConnectSensors sensor firmware

The sensor side of the ConnectSensors protocol as an ESPHome external component:
a ConnectSensors sensor is a YAML file. It runs on ESP32 and on nRF52 with an
SX126x or SX127x radio, mains powered or on `deep_sleep`. The nRF52 notes are in
"nRF52" below.

Specification: [02 Frame format](../../spec/02-frame-v1.md),
[03 Payload](../../spec/03-payload-v1.md), [04 Pairing](../../spec/04-pairing.md)
and [08 Sensor behaviour](../../spec/08-sensor-behavior.md).

## Building a sensor

Start from [`examples/sensor-heltec-v3.yaml`](../../examples/sensor-heltec-v3.yaml)
(mains) or
[`examples/sensor-heltec-v3-deep-sleep.yaml`](../../examples/sensor-heltec-v3-deep-sleep.yaml)
(battery). Both are a contact sensor on a Heltec WiFi LoRa 32 V3 with a reed
switch on GPIO6 and PRG as the pairing button.

1. Make the identity: a `dev_eui` (16 hex digits, unique per device) and a
   `root_key` (`openssl rand -hex 16`). Put them in `secrets.yaml`.
2. Print the pairing code (`CS:1:...`) with
   `python3 devtools/cs_pairing_code.py --secrets secrets.yaml`. It holds the root
   key, so treat it like one; the build never logs it, and `root_key` and
   `pairing_code` are marked sensitive so ESPHome masks them.
3. Give the code to the server. For the development server:
   `python3 devtools/cs_testserver.py --key <proxy key> --device CS:1:... --state pairings.json`,
   with a [proxy](../cs_proxy/README.md) running.
4. Flash the sensor near the proxy. Unpaired, it opens a join window at power-on
   (below); press the pairing button to open another. The server logs `JOIN`,
   `KEY_EXCHANGE`, the first session uplink and `PAIRED`, then every uplink
   decrypted.

### Join window and hint

An unpaired sensor sends `JOIN` only in a join window (04 section 4.5). One opens
at power-on, when a factory reset completes, and on a short press. For 10 minutes
the sensor repeats the same `JOIN`: on the 4, 12 and 30 s retry schedule, then
every 30 to 40 s, until it is answered. A press while the `JOIN` is unanswered
restarts the 10 minutes and, if the last transmission ended 4 s or more before,
repeats the `JOIN` at once; it never makes a new key pair. A wake from deep sleep
is not a power-on and opens no window. So the code can be entered before or after
the sensor is powered, and a sensor left unpaired stops transmitting after 10
minutes.

Each `JOIN` carries a hint in the clear (02 section 11.1): the profile id, a space
and the device's name (`friendly_name`, else `name`), cut to 30 bytes, with each
byte outside printable ASCII sent as `?`. Home Assistant shows it before it has the
code, so the user can tell which device to add. Anyone in range can read it during
a join window too: choose a name you are happy to broadcast. The `dev_eui` stays
hidden. The hint is unverified until the code's key checks the frame.

### Configuration

```yaml
cs_sensor:
  radio_id: lora               # an sx126x or sx127x, set to the region profile
  region: US915
  dev_eui: !secret cs_dev_eui  # or pairing_code: "CS:1:..." instead of both
  root_key: !secret cs_root_key
  profile: ESPHOME             # profile id in the pairing code (default ESPHOME)
  heartbeat: 60min             # 1 to 1440 minutes; SET_HEARTBEAT overrides it
  firmware_version: "1.0.0"    # optional, sent in the first heartbeat after boot
  battery: batt_percent        # optional sensor, 0-100 %, or
  battery_voltage: batt_volts  # optional sensor, in volts; both ride on heartbeats only
  charging: on_usb             # optional binary sensor, on while the battery charges
  pairing_button: pair_btn     # binary sensor: short press pairs, 10 s hold resets
  deep_sleep_id: sleeper       # optional; see "Deep sleep"
  pairing_window: 60s          # deep sleep: awake this long after a reset or a button wake (not the join window)
  max_sleep: 15min             # deep sleep: optional cap, so polled sensors get read
  readings:
    - channel: 0
      kind: contact            # a kind from 03 section 4
      binary_sensor: door      # binary kinds take a binary_sensor, the others a sensor
      confirmed: true          # default true for contact, motion, leak and tamper
      min_interval: 0s         # at most one frame per interval for this reading
    - channel: 1
      kind: temperature
      sensor: temp             # in degrees Celsius; sent in 0.01 degree steps
      delta: 0.5               # report when it moved this far from what the server has
      min_interval: 5min
```

- Each reading's value is scaled from the ESPHome unit to the wire unit of its
  kind (degrees to 0.01 degrees, volts to millivolts, metres to millimetres,
  hPa to 0.1 hPa, % to 0.01 % for humidity and moisture). `multiply:` overrides
  the factor. A sensor with no value (NaN) sends the kind's "unknown" value.
- A change is reported when the value differs from what the server last saw by
  `delta` or more (without `delta`, any change in the value as sent, which
  validation warns about for numeric kinds), and `min_interval` has passed
  since that reading last caused a frame. Every frame carries the full state.
- `button`, `firmware_version`, `raw` and `text` cannot be readings; channel
  `0xFF` belongs to the battery and `charging`.
- `charging` is on (1) only while the battery takes charge: off on battery, and
  off again on external power once the battery is full (03 section 5). A change
  sends a frame while the sensor is awake; asleep, the next wake carries it.
- The readings, battery, `charging` and `firmware_version` must fit in one frame (63 bytes,
  16 readings); validation says so if they do not.
- The radio must match the region profile, as for `cs_proxy`, including
  `rx_start: true`. That lets the driver report a packet that is still arriving,
  so an RX window stays open until it ends (01 section 4). `cs_sensor` puts the
  radio to sleep outside its RX windows, so it never listens all the time.

Diagnostic entities, all optional:

```yaml
sensor:
  - platform: cs_sensor
    uplink_counter: {name: "LoRa uplink counter"}
    undelivered: {name: "LoRa undelivered uplinks"}
    last_rssi: {name: "LoRa last downlink RSSI"}
    last_snr: {name: "LoRa last downlink SNR"}
text_sensor:
  - platform: cs_sensor
    pairing_state: {name: "LoRa pairing state"}   # unpaired, joining, session, paired
```

### Deep sleep

With `deep_sleep_id`, `cs_sensor` decides when to sleep and for how long, so the
`deep_sleep` component must have no `run_duration` or `sleep_duration`. It stays
awake while the core holds (transmitting, RX1 and RX2, retries, work to send),
while the pairing button is down, and for `pairing_window` after a reset or a
wake by an `esp32_ext1_wakeup` pin (the pairing button). A join window needs no
`pairing_window`: the core holds through the `JOIN`'s repeats for its 10 minutes,
so the sensor stays awake on its own. Otherwise it sleeps
until the core's next timer (the heartbeat), a reading's `min_interval`, or
`max_sleep`, whichever comes first. Wake it on the reading inputs with
`deep_sleep`'s `wakeup_pin` (`wakeup_pin_mode: INVERT_WAKEUP` for a contact, so
both edges wake it), and on the pairing button with `esp32_ext1_wakeup`.

**A deep-sleep wake is not a boot.** Before sleeping, the component stores the
core's RAM state (`SensorCore::suspend()`, a `WarmState`), what the server last
saw of each reading, and the clocks, in 1.7 KB of RTC memory. After a wake,
`SensorCore::resume()` takes the place of `begin()`:

- **Counter block:** it carries on with the block reserved before the sleep, so
  a wake writes nothing to flash. The stored reservation is always ahead of every
  counter used, so a power loss later still starts above them (02 section 8.2).
- **`TIME_UNSURE`:** the ESP32 RTC keeps Unix time through deep sleep, so a
  clock that was valid stays valid (08 section 3.1), and no boot uplink is sent
  (08 section 9). The heartbeat schedule and the 24-hour confirmed uplink go on.
- **Monotonic clock:** `esp_timer` restarts at every wake, so the component adds
  an offset: the monotonic time at sleep plus the RTC time slept. The core's
  timers stay on one clock.

A wake is a boot instead whenever any of that is missing: a reset other than a
deep-sleep wake, a snapshot that fails its check or was taken with work pending,
storage that no longer matches it (a different counter reservation or pairing
state), or an RTC that went backwards. The core then runs `begin()` as after a
power-on. Spec 08 section 9 states the rule. `tests/sensor_core` covers resume,
each rejection, and a lost RTC across the sleep.

**What a boot sends.** A boot reserves the next block of 64 uplink counters, so
the counter jumps. A paired sensor then sends one confirmed uplink with
`TIME_UNSURE` set (08 section 9):

- `HEARTBEAT_CONFIRMED`, with the full state, battery and `firmware_version`, if
  the RTC still holds a valid clock, for example after a software reset;
- `SYNC`, with the same readings, if the clock is gone. On an ESP32 that is any
  power loss, a hard reset through EN, or flashing over USB.

Its answer sets the clock, and `TIME_UNSURE` clears from the next uplink.

### Triggers

Each is an ordinary ESPHome automation under `cs_sensor:`. The first six are the
user feedback of 08 section 11; after each, the sensor stays awake 4 s so an LED
pattern or a beep plays out before it sleeps.

| Trigger | When |
|---|---|
| `on_pairing_started` | A join window opened (power-on, factory reset or a short press while unpaired), or a press restarted it |
| `on_paired` | The key exchange finished |
| `on_pairing_failed` | The join window ended with `JOIN` unanswered, or the first session uplink got no answer |
| `on_factory_reset` | The button was held 10 s |
| `on_button_answered` | The uplink a press while paired sent was answered |
| `on_button_unanswered` | That uplink was not answered after its retries (about a minute) |
| `on_sleep` | The radio is asleep and the chip sleeps next |
| `on_wake` | Back from a sleep that kept RAM (nRF52 only) |

```yaml
cs_sensor:
  # ...
  on_paired:
    - script.stop: led_pairing
    - script.execute: led_paired   # three quick blinks
  on_sleep:
    - output.turn_off: led
```

On ESP32 `on_sleep` is the last thing before a reboot, so only actions that finish
at once (an `output.turn_off`) take effect there; a `delay` never ends. The feedback
of a press belongs to the uplink that press sent, not to one already in flight.
`examples/sensor-heltec-rc52.yaml` has the full set of LED patterns.

**Pairing it again.** Remove the device in Home Assistant first, then press the
button: its next uplink brings `LEAVE`, and it returns to unpaired by itself. A
factory reset before the removal leaves the server holding a session the sensor no
longer has. The reset opens a join window, and the server shows that `JOIN` as a
known device asking to pair again; it pairs once the user confirms (07 section
11.1).

### nRF52

`examples/sensor-heltec-rc52.yaml` is the nRF52 example (Heltec RadioCore RC52-62,
nRF52840 + SX1262). The component is the same; these parts differ from ESP32:

- **Sleep keeps RAM.** ESPHome's timed `deep_sleep` on nRF52 idles the chip and
  returns when the time is up; nothing reboots. So there is no snapshot and no
  `resume()`: the core, its timers and the readings carry on after the sleep, and
  the log says `Woke from deep sleep after N s, by the timer` or `by a pin`. Only a
  reset is a boot (`Started`).
- **Refresh the battery in `on_wake`.** After every sleep, a due periodic
  heartbeat waits for new values from each configured `battery`, `battery_voltage`
  and `charging` source, up to 100 ms from wake. The RC52 uses 10 ms to settle
  the divider before reading the ADC. If a source stays silent (including an
  unchanged binary state that ESPHome suppresses), the heartbeat uses its last
  known value at the deadline. Contact reports and button presses do not wait.
- **Pins wake it through their interrupts.** `deep_sleep` has no `wakeup_pin` on
  nRF52. A `gpio` binary sensor's interrupt ends the sleep, so every reading input
  and the pairing button wake it without further configuration. A debounce filter
  only delivers the edge once the loop runs again, so the component stays awake
  for one second after every sleep; keep `delayed_on_off` well under that.
- **The reed switch (P1.06) and USER (P1.10) each keep a GPIOTE IN channel
  during timed sleep.** ESPHome's `gpio` binary sensor defaults to both edges
  (`esphome/components/gpio/binary_sensor/__init__.py` and `zephyr/gpio.cpp`:
  `INTERRUPT_ANY_EDGE` becomes `GPIO_INT_EDGE_BOTH`). Timed sleep leaves the
  interrupts armed (`deep_sleep/deep_sleep_zephyr.cpp`).
  Zephyr's `drivers/gpio/gpio_nrfx.c` (sdk-nrf 2.9.2) uses a channel for each
  edge-triggered input unless its bit is set in the GPIO port's `sense-edge-mask`.
  The nRF52840 has eight channels in total (`GPIOTE_CH_NUM` in
  `nrf52840_peripherals.h`), so at most eight such inputs, fewer if other
  functions use channels.
  Level interrupts use PORT/SENSE. To use it for edges too, set the pin's bit
  in a devicetree overlay (`dts/bindings/gpio/nordic,nrf-gpio.yaml`). The
  `croxel_cx1825` board leaves the mask unset (zero), and ESPHome has no nRF52
  YAML option for it ([#136](https://github.com/chrisuthe/ConnectSensors/issues/136)).
- **A sleep can end up to a second early.** ESPHome sleeps in one-second steps and
  loses a step when something else wakes the main thread. The component just
  plans again.
- **The clock.** The monotonic clock is Zephyr's uptime, which runs through sleep.
  No clock survives a reset, so Unix time is the time the server last set plus the
  uptime since, and every boot sends `SYNC` with `TIME_UNSURE`.
- **Storage.** ESPHome preferences are Zephyr settings on NVS, eight 4 KB pages
  on an nRF52840. `save()` commits before it returns, as on ESP32. A factory reset
  overwrites the blobs with zeros, which load as absent.
- **Randomness.** `random_bytes()` is `sys_rand_get()` on the nRF52's hardware RNG
  (`CONFIG_ENTROPY_DEVICE_RANDOM_GENERATOR`), and needs no seed.
- **Flashing while it sleeps.** Wake the sensor with USER or RESET before uploading.
  ESPHome queues the [1200 bps touch](https://github.com/chrisuthe/ConnectSensors/issues/135)
  for the main loop, which cannot enter the bootloader until timed sleep returns.
  An unpaired sensor with nothing scheduled sleeps for a day.
- **Bootloader warning.** At boot ESPHome warns for Adafruit versions below 0.11.0:
  `Adafruit_nRF52_Bootloader version 0.9.0 has known stability issues. Please update it to 0.11.0 or newer.`
  The RC52 example deliberately leaves the bootloader and SoftDevice as shipped.
- **A warning at every wake.** ESPHome logs that `cs_sensor` "took a long time for
  an operation", because the sleep runs inside the component's loop. It is
  harmless.
- **Key work.** On the RC52 the JOIN key pair takes 50 to 53 ms in 12 or 13 slices,
  the Ed25519 tag 54 ms in 13 and the key exchange's shared secret 135 ms in 32;
  the longest slice is 4.5 ms. The debug log gives each job's time and slices.

**Battery readings without a battery.** `battery_voltage` reports whatever the
board's divider sees. With no cell fitted, a Heltec V3 on USB reads close to 0 V,
which means "no battery", not a flat one. The example drives ADC_Ctrl (GPIO37) low
to enable the divider, as V3.1 and V3.2 boards need; on a V3.0 board it must be
high, or the reading stays near 0 V even with a cell fitted.

### Flash wear

Storage is one ESPHome preference (NVS) per blob, committed before `save()`
returns. Writes happen on a counter reservation (every 64 uplinks, and at each
boot), on pairing, on `SET_HEARTBEAT`, and on every accepted downlink (the
session floor). A contact sensor with 10 events and 6 confirmed heartbeats a day
writes about 20 small records a day. NVS spreads them over its pages, so wear is
negligible at that rate. A sensor answered many times a minute could defer the
floor until before it sleeps, as 08 section 2 allows; the core does not yet.

### Randomness

The core needs a CSPRNG for its ephemeral X25519 keys and retry jitter. ESP-IDF's
RNG is only pseudo-random unless Wi-Fi or Bluetooth is running, which a battery
sensor does not do. So, in `setup()`, the component takes a 32-byte seed from
the SAR ADC noise source (`bootloader_random_enable()`). Each request then hashes
the seed, a counter and fresh `esp_fill_random()` output with SHA-256, and the
seed is ratcheted forward. `rand()` is never used.

The noise source takes over the ADC and powers it down afterwards, and ESP-IDF
requires it to be done before the ADC driver is set up. So `cs_sensor` sets up
just before ADC sensors (setup priority `DATA + 1`), and its `loop()` uses the
radio only once the radio has set up. On nRF52, `random_bytes()` is the hardware
RNG and needs no seed (see "nRF52").

## Protocol core

This directory also holds `sensor_core`, a C++ library with no ESPHome
dependency, which the component wraps.

## Files

| File | Contents |
|---|---|
| `__init__.py`, `sensor.py`, `text_sensor.py` | YAML schema, validation and code generation |
| `cs_sensor.h/.cpp` | The ESPHome component: platform interfaces, readings, button, deep sleep |
| `sensor_core.h/.cpp` | Frames, readings, pairing and sensor behaviour, plus the platform interfaces |
| `cs_crypto.h/.cpp` | AES-128, AES-128-CCM with an 8-byte tag, HKDF-SHA256 |
| `cs_x25519.h/.cpp` | X25519: the Montgomery ladder, in steps, for the `KEY_EXCHANGE` shared secret |
| `cs_ed25519.h/.cpp` | Multiples of the base point, in steps: Ed25519 public keys for tags, X25519 public keys for `JOIN` |
| `cs_ed25519_table.h` | The comb table of base-point multiples, generated by `tests/sensor_core/gen_ed25519_table.py` |
| `cs_fe25519.h/.cpp` | Field arithmetic shared by X25519 and Ed25519 |
| `cs_sha512.h/.cpp` | SHA-512, for Ed25519 |
| `cs_sha256.h/.cpp` | SHA-256 and HMAC-SHA256, copied from `cs_proxy` |
| `cs_clock.h` | The 64-bit microsecond clock, per platform, copied from `cs_proxy` |

Tests: [`tests/sensor_core`](../../tests/sensor_core), run with
`make -C tests/sensor_core`. They build with plain `g++` under ASan and UBSan.

## What the core does

- **Frames (02):** key derivation for the root and session key sets, the 8-byte
  key-fingerprint tags (02 section 6.1: HMAC seed, Ed25519 public key, SHA-256)
  per epoch and per bootstrap block, cached and computed ahead of the epoch
  boundary, sealing uplinks, and opening and checking downlinks (02 section 10.2).
- **Key work:** tags, the `JOIN` key pair and the `KEY_EXCHANGE` shared secret
  are computed a slice at a time, at most `KEY_SLICE_US` (4 ms) per `loop()`
  pass, so they never block the loop. A `KEY_EXCHANGE` is verified and its root
  floor stored inside `on_receive`; the sensor stays `JOINING` and sends nothing
  until loop() has derived `k_session` (04 sections 4.3 and 4.6).
  A frame whose tag is not ready waits for it. Tags are computed ahead where a
  frame is likely to need them: the `JOIN`'s key pair and tag right after the
  press, the next epoch's in the 5 minutes before the boundary, and the next
  bootstrap block's while uplinks go out as `SYNC`. `next_wake_us()` asks for a
  wake when that 5-minute window opens; with deep sleep the component does not
  wake for it, and a frame after the boundary waits for its tag instead.
- **Counters:** uplink counter reservation in blocks of 64 (02 section 8.2),
  and the session and root downlink floors (02 section 8.4). The root floor
  survives `JOIN`, pairing and `LEAVE`; only a factory reset clears it.
- **Readings (03):** encoding, with duplicate `(channel, kind)` pairs and
  oversized lists refused; decoding, which `SET_VALUE` (`0x40`) uses.
- **Behaviour (08):** state-change frames, heartbeats with the full state and
  `firmware_version` in the first one after boot, confirmed uplinks with the
  retry schedule, RX1 and RX2, `DL_ACK`, `PENDING`, contact loss and `SYNC`, clock
  keeping and `TIME_UNSURE`, the 1% airtime budget, the 2 s bound on a radio
  that refuses to transmit (08 section 4.3), and boot.
- **Pairing (04):** `UNPAIRED`, `JOINING`, the provisional `SESSION` and
  `PAIRED` with every exit 04 section 4.3 defines (an unanswered first session
  uplink, a restart, a session downlink that makes it `PAIRED`), the `JOIN`,
  `KEY_EXCHANGE` and first-session-uplink exchange, the pairing button (04
  section 4.5) and the join window, the `JOIN` hint (02 section 11.1), `LEAVE`, and
  the factory reset.
- **Pairing code (04 section 3):** builds the `CS:1:...` string, so firmware can
  print its own code.

## Platform interfaces

The core never calls the platform directly; the ESPHome component supplies
(on ESP32; "nRF52" above lists what differs there):

| Interface | Provides | ESPHome component |
|---|---|---|
| `Clock` | Monotonic microseconds, and Unix time from the RTC (or "unknown") | `esp_timer_get_time()` plus the deep-sleep offset; `gettimeofday` / `settimeofday` |
| `Radio` | `transmit`, `start_receive`, `stop_receive`, `receiving` (a packet is arriving), and the frame airtime | `start_transmit_async` with a transmit listener, `set_mode_rx` / `set_mode_sleep`, `is_receiving()`, the LoRa airtime formula |
| `Storage` | Load, save and erase of five small blobs; `save` returns true only once the write is durable | ESPHome preferences in NVS, then `sync()` |
| `Random` | A CSPRNG; it makes the ephemeral X25519 keys | See "Randomness" |

The platform calls `begin()` once after boot (or `resume()` after a deep-sleep
wake), `loop()` often, `on_tx_done()` when
a transmission ends and `on_receive()` for each received packet. While `hold()`
is true the core is transmitting, inside or waiting for an RX window, holding
retries or computing a key, and the device must stay awake. `next_wake_us()` says when the next
timer is due, for example the next heartbeat.

The application sets state readings with `set_state()`, asks for a frame with
`report()` and sends events (a button press) with `send_event()`. The pairing
button maps to `short_press()` and, after a 10-second hold, `factory_reset()`.
`on_set_value`, `on_command` and `on_event` call back into the application.

`ReportedReading` decides when a reading's new value is worth a frame: a change
beyond its `delta` or of one wire step, after its `min_interval`. The boot uplink
carries the values present at boot; a value that first arrives later is reported
like a change.

The ESPHome component disables its `loop()` when idle. Reading, button and radio
callbacks re-enable it, and a `set_timeout` wakes it for `next_wake_us()`, a
reading's `min_interval`, the 10-second button hold and the end of the pairing
window. It stays enabled while `hold()` is true, since the core then needs
frequent passes.

## Crypto provenance

| Primitive | Source | Licence |
|---|---|---|
| AES-128, AES-CCM, HKDF | Written for this repository | The repository's |
| X25519 | The Montgomery ladder of RFC 7748; public keys through the Ed25519 comb | Public domain (ladder after TweetNaCl) |
| SHA-256, HMAC | `components/cs_proxy/cs_sha256.*` | The repository's |
| Field arithmetic, Ed25519 key generation | ref10 (Bernstein, Duif, Lange, Schwabe, Yang; SUPERCOP): radix 2^25.5 field, point formulas, signed radix-16 comb with constant-time table selection | Public domain |
| SHA-512 | Written for this repository (FIPS 180-4) | The repository's |

None of it uses platform crypto APIs, so ESP32 and nRF52 run the same code. The
tests check AES against FIPS 197, CCM against RFC 3610, HKDF against RFC 5869,
X25519 against RFC 7748, Ed25519 key generation against RFC 8032, both against
the TweetNaCl code they replaced (`tests/sensor_core/ref_tweetnacl.h`) on random
keys, and all of them against the spec vectors. `make -C tests/sensor_core` also
prints a benchmark of old against new and checks the comb table is up to date.

The comb table is 16 tables of 8 points, 12 KB of flash: about 1% of an nRF52840's
1 MB and far less of an ESP32's 4 MB or more. Doubling it to ref10's 32 tables
saves about 8% of the time on the host, and halving it costs about as much; the
slicing already keeps a key generation off the loop, so the middle size was chosen.

## Why `cs_sha256` and the region table are copied, not shared

Sharing it would need a third component, say `cs_common`, that both components
`AUTO_LOAD`. ESPHome's `external_components` only loads the components a
configuration lists when it has a `components:` list, and every proxy
configuration lists exactly `[cs_proxy]` (or `[cs_proxy, ssd1306_paced]`), so
moving the code would break every existing proxy configuration until its owner
adds `cs_common`. The copy differs only in its namespace. The region profiles in
`__init__.py` (`REGIONS`, `PENDING_REGIONS`) are copied the same way.
`make -C tests/sensor_core` fails if either copy drifts.

The other shared parts are small: header parsing and the airtime formula. The
sensor parses downlink headers inside `open_frame`. Its own copy of the airtime
formula is `lora_airtime_us` in the core, which `Radio::airtime_us` calls with the
region profile's settings; both cores test it against the same vectors.

## Readings of the spec

Where the spec is silent or ambiguous, the core takes the conservative reading:

- After 3 undelivered confirmed uplinks, every confirmed attempt is a `SYNC`
  until a downlink is accepted, not only the next one (08 section 6).
- A state change abandons pending retries. The abandoned uplink does not count
  as undelivered, because 08 section 5 reserves that for an uplink whose last
  retry went unanswered. A frame carrying an event (a button press) is never
  abandoned, because the new frame would deliver the event again under a new
  counter.
- Heartbeats are scheduled at `h` plus or minus 10% (08 section 4.2), but never
  more than 24 hours after the last confirmed uplink (08 section 3.3). With `h`
  near 1440 minutes the two conflict, and the 24-hour MUST wins.
- `firmware_version` rides on heartbeats until one carrying it is answered, or
  goes out unconfirmed.
- The follow-up heartbeat that `PENDING` asks for (08 section 7) is confirmed
  only when that downlink came in RX2. It gets no retries and is never
  undelivered, unless it had to go out as `SYNC` for want of a clock (08
  section 3.2), which cannot happen right after a downlink set the clock.
- Without a clock, unconfirmed frames are sent as `SYNC` too, since normal tags
  cannot be computed (08 section 3.2).
- On `LEAVE`, the keys are erased when the final `HEARTBEAT` finishes
  transmitting. Its RX1 still opens, but nothing in it can verify. Commands
  after `LEAVE` in the same downlink still run, in order.
- A truncated command ends command processing for that downlink.
- Downlink tags are not checked: the MIC covers them, and 02 section 10.2 does
  not list them.
- The uplink counter never uses `0xFFFFFFFF`.
- A storage that cannot erase gets the blob overwritten with zeros, which load
  as absent, so a factory reset still forgets the keys.

## Not done yet

- nRF52 sleep and active current, and so battery life (#38): not measured.
- Flash wear on nRF52 from counter reservation: not measured. The write rate is
  the one in "Flash wear".
- Channel activity detection before transmitting (08 section 4.3, a SHOULD).
- The sleep-current cost of a GPIOTE IN channel on nRF52 is unmeasured.
  It needs a current meter (#38).
- An nRF52 example for the Seeed XIAO nRF52840 + Wio-SX1262 (#38).
- The radio listener still takes `on_packet(const std::vector<uint8_t> &, ...)`;
  ESPHome warns that this form goes in 2027.6.0 in favour of `std::span`.
