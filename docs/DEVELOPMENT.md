# Developing ConnectSensors

How the repository is laid out and how to run its tests. To set up a network, start
from the [README](../README.md).

## Repository

| Path | Contents |
|---|---|
| [`docs/DESIGN.md`](DESIGN.md) | Design overview and open questions |
| [`spec/`](../spec/) | The protocol specification, self-contained, with test vectors and a reference implementation in Python |
| [`components/cs_proxy/`](../components/cs_proxy/) | ESPHome external component: the proxy |
| [`components/cs_sensor/`](../components/cs_sensor/) | ESPHome external component: the sensor, on the host-tested protocol core (`sensor_core`) |
| [`components/ssd1306_paced/`](../components/ssd1306_paced/) | ESPHome external component: an SSD1306 display driver that never blocks the main loop for a whole frame |
| [`python/`](../python/) | The `connectsensors` Python package: the reference implementation, packaged for network servers such as the Home Assistant integration |
| [`devtools/cs_testserver.py`](../devtools/cs_testserver.py) | Development server for testing proxies and pairing sensors, and a federation home (`--mailbox`) |
| [`devtools/cs_pairing_code.py`](../devtools/cs_pairing_code.py) | Prints a sensor's pairing code from its DevEUI and root key |
| [`devtools/bench/`](../devtools/bench/) | Bench runner: scenarios against a proxy with the test transmitter, measuring downlink timing on air, and run records |
| [`devtools/press.py`](../devtools/press.py) | Press ESPHome API buttons and call actions from the command line |
| [`mailbox/`](../mailbox/) | `cs-mailbox`, the reference mailbox server for federation (spec 09), and its container image |
| [`examples/`](../examples/) | ESPHome configurations for a proxy, sensors (mains, deep sleep and the RC52) and a test transmitter |
| [`tests/`](../tests/) | Unit tests for the proxy and sensor cores, a smoke test for the test server, the proxy engine run as a host program against it, homes federating through `cs-mailbox`, and its container image |

Without Home Assistant, [`devtools/cs_testserver.py`](../devtools/cs_testserver.py)
stands in for the network server: the
[proxy quick start](../components/cs_proxy/README.md#quick-start) and
[Building a sensor](../components/cs_sensor/README.md#building-a-sensor) use it.

## Running the tests

```
pip install cryptography
python3 spec/tools/csframe.py verify spec/vectors   # spec test vectors
make -C tests/proxy_core                            # proxy core, C++
make -C tests/sensor_core                           # sensor core, C++
python3 tests/devtools/test_testserver.py           # test server
make -C tests/host_proxy                            # proxy engine on the host against the test server, and the bench runner simulated
make -C tests/federation                            # cs-mailbox against 09, and two homes through it (needs websockets)
make -C tests/mailbox-image                         # the cs-mailbox image in both modes (docker, or CONTAINER_ENGINE=podman)
tests/package/check.sh                              # Python package build and smoke test (needs uv)
```

CI runs each of these as its own job in [`.github/workflows/tests.yml`](../.github/workflows/tests.yml),
along with ESPHome config validation and compiles against ESPHome `dev`.
