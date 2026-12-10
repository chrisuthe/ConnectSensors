# ConnectSensors

Long-range, encrypted battery sensors for Home Assistant, built with ESPHome and LoRa.

A sensor sleeps on its battery and wakes to send what changed. Any ESPHome board
with a LoRa radio acts as a proxy (the gateway): it forwards every frame it hears
to Home Assistant without being able to read it. Home Assistant decrypts the
frames, checks them and turns them into entities. Neighbours can choose to carry
each other's sensors through mailbox servers, so every proxy adds coverage for
everyone who opts in.

> **Status: early.** The protocol is a draft and the hardware is on the bench. It
> pairs, reports and federates end to end, but it isn't ready for anything you
> depend on yet. See [Status](#status).

## Why ConnectSensors

- **Range.** It uses LoRa on 915 MHz. Sub-GHz LoRa goes much farther than Wi-Fi,
  Zigbee or Bluetooth, and passes through walls and floors better. That makes it a
  fit for a detached garage, the mailbox at the road, a shed or a well pump. More
  proxies, yours or your neighbours', extend that range. Field range figures are
  not published yet.
- **Years on a battery.** A sensor sends a state change as it happens and a
  heartbeat every 30–60 minutes, and sleeps the rest of the time. The spec's budget
  for a contact sensor is about 80 mAh a year
  ([spec 08 section 10](spec/08-sensor-behavior.md#10-power-informative)). This
  hasn't been measured on hardware yet
  ([#38](https://github.com/chrisuthe/ConnectSensors/issues/38)).
- **Encrypted end to end.** Each frame is encrypted with keys only your Home
  Assistant holds. Proxies and mailbox servers forward frames they can't read.
  Sensors never send a fixed ID: the tag that addresses their frames changes every
  hour.
- **Many proxies, one network.** Put proxies wherever you need coverage. Home
  Assistant merges the copies of each frame and answers through the proxy that
  heard it best.
- **Two-way.** Door opens and other important changes are confirmed: the sensor
  retries until Home Assistant acknowledges them. Home Assistant can also send it
  commands, such as a new heartbeat interval.
- **Supervised.** A sensor that goes quiet is shown as *unreachable* and its
  readings as unavailable, never as its last value. A quiet leak sensor isn't
  "dry". Low batteries raise a repair.
- **Easy pairing.** Power the sensor on, pick it from the *devices nearby* list in
  Home Assistant and paste its pairing code.
- **Plain ESPHome.** Proxies and sensors are ESPHome YAML on boards you can buy
  today: an ESP32 or nRF52 with an SX126x or SX127x radio.
- **Open, no cloud.** No account or hub is needed, and no vendor server is
  involved. The protocol is an open specification ([`spec/`](spec/), CC BY 4.0),
  and anyone can implement it.

## Federation: share coverage with your neighbours

Federation is optional and off until you turn it on. Homes connect to a mailbox
server, which passes each frame only to its owner. It holds no keys and reads no
readings. The modes differ only in who may join the mailbox:

| Mode | Mailbox | Who joins | Good for |
|---|---|---|---|
| 1 Standalone | none | - | Your own proxies only: the default |
| 2 Private | your group's own server | by invite or admin | A street, a family, a farm and its neighbours |
| 3 Public | a large operator's server | account holders | A town-wide or club-run network |
| 4 Open | any server | anyone, rate-limited | Best-effort coverage from strangers |

A sensor that only a neighbour's proxy can hear still reaches you. Its
acknowledgements and queued commands go back through that proxy. Your proxies can
carry your neighbours' sensors the same way. Replies for neighbours are capped (by
default 0.5% of a proxy's airtime) and your own sensors always come first.
**Pairing is never federated:** you pair a sensor near one of your own proxies.

To host a mailbox, use [`cs-mailbox`](mailbox/README.md). It comes as the container
image `ghcr.io/chrisuthe/cs-mailbox` and as a Home Assistant app,
[HAOS-cs-mailbox](https://github.com/chrisuthe/HAOS-cs-mailbox). The protocol is
[spec 09](spec/09-federation-relay.md). Home Assistant joins a mailbox from the
integration's **Configure** page; see
[Federation](https://github.com/chrisuthe/connect-sensors-ha#federation) in the
integration's README.

## Getting started: a Heltec LoRa 32 as the gateway, an RC52 as the sensor

This builds a proxy on a Heltec WiFi LoRa 32 V3 and a battery door sensor on a
Heltec RadioCore RC52. Both use the US915 profile; EU868 isn't usable yet.

**You need:**

- A [Heltec WiFi LoRa 32 V3](https://heltec.org/project/wifi-lora-32-v3/), 863–928 MHz
  version (ESP32-S3 + SX1262).
- A Heltec RadioCore RC52 (nRF52840 + SX1262) with a LiPo cell, a reed switch and a
  magnet.
- Home Assistant 2026.10 or later.
- ESPHome 2026.12 or later. Until that's released, use ESPHome's `dev` branch:
  `pip install "esphome @ git+https://github.com/esphome/esphome@dev"`.
- A clone of this repository, for the example configurations and the pairing-code
  tool. The configurations fetch the components from GitHub themselves.

### 1. Install the Home Assistant integration

1. In HACS, add `https://github.com/chrisuthe/connect-sensors-ha` as a custom
   repository of type **Integration**. Download **ConnectSensors** and restart Home
   Assistant.
2. **Settings → Devices & services → Add integration → ConnectSensors.** Choose the
   `US915` region and keep the default UDP port, 47800.

The [integration's README](https://github.com/chrisuthe/connect-sensors-ha) covers
installing without HACS.

### 2. Flash the gateway (Heltec LoRa 32 V3)

1. On the integration's page, click **Add proxy**. It shows a `cs_proxy:` snippet
   with a generated key and Home Assistant's address.
2. Copy [`examples/proxy-heltec-v3.yaml`](examples/proxy-heltec-v3.yaml) into your
   ESPHome folder. Set `server_host` to the address from the snippet. Put the key
   in `secrets.yaml` next to it, with your Wi-Fi:

   ```yaml
   wifi_ssid: "your-network"
   wifi_password: "your-password"
   cs_proxy_key: "<the key from the snippet>"
   ```

3. Connect the board over USB and run `esphome run proxy-heltec-v3.yaml`.

The proxy shows up as a device in Home Assistant when it first connects. Its screen
shows the server connection, Wi-Fi and the frames it hears.

### 3. Flash the sensor (RC52)

1. Make the sensor's identity and print its pairing code:

   ```
   pip install cryptography
   python3 devtools/cs_pairing_code.py --dev-eui $(openssl rand -hex 8) --root-key $(openssl rand -hex 16)
   ```

   The code (`CS:1:...`) holds the sensor's secret key. Keep it the way you'd keep
   a password. You'll need it again if you remove the sensor from Home Assistant
   and add it back.
2. Copy [`examples/sensor-heltec-rc52.yaml`](examples/sensor-heltec-rc52.yaml) into
   your ESPHome folder and add the code to `secrets.yaml`:

   ```yaml
   cs_rc52_pairing_code: "CS:1:..."
   ```

3. Wire the reed switch between P1.06 and GND. The board's USER button is the
   pairing button.
4. Connect the RC52 over USB and run `esphome run sensor-heltec-rc52.yaml`. If it's
   already running and asleep, press USER or RESET first so the upload can reach it.

### 4. Pair

For 10 minutes after power-on, the sensor asks to be paired. Home Assistant shows
a *New Connect Sensors device nearby* notification.

1. Open **Add device** on the integration's page and pick the sensor from the list.
2. Paste its pairing code.

It pairs on its next call, usually within about 40 seconds. Its LED blinks three
times, and the door, battery and charging entities appear. If the 10 minutes have
passed, press USER to open a new window.

From then on, every door open and close is sent as it happens and confirmed. The
sensor checks in every 30 minutes with its battery level.

To build other sensors, see [`components/cs_sensor/README.md`](components/cs_sensor/README.md).
It covers mains-powered and deep-sleep ESP32 sensors, all the configuration and
every reading kind: contact, motion, leak, temperature, humidity, buttons, counters
and more. For other proxy boards and options, see
[`components/cs_proxy/README.md`](components/cs_proxy/README.md).

## Status

| Part | State |
|---|---|
| Proxy (`cs_proxy`) | Working on the Heltec V3. Downlinks start a median 6.6 ms after their receive window opens, against a 0–81 ms budget. |
| Sensor (`cs_sensor`) | Working on ESP32 (Heltec V3) and nRF52 (RC52): pairing, confirmed state changes, deep sleep and LED feedback. Battery life isn't measured yet ([#38](https://github.com/chrisuthe/ConnectSensors/issues/38)). |
| Home Assistant integration | [connect-sensors-ha](https://github.com/chrisuthe/connect-sensors-ha) [0.3.0](https://github.com/chrisuthe/connect-sensors-ha/releases/tag/v0.3.0), on HACS as a custom repository |
| Federation | Working end to end through `cs-mailbox`. Tested with two Home Assistant instances and in CI. |
| Python package | [`connectsensors`](https://pypi.org/project/connectsensors/) 0.5.0, the reference implementation that the integration uses |
| Not implemented | EU868, MQTT transport, mDNS discovery, device-profile distribution ([spec 10](spec/10-control-plane.md)) |

## Learn more

- [`docs/DESIGN.md`](docs/DESIGN.md): how it fits together, and open questions.
- [`spec/`](spec/): the protocol specification, with test vectors and a reference
  implementation.
- [`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md): repository layout, the development
  server and running the tests.
- [`SECURITY.md`](SECURITY.md): reporting a vulnerability.
