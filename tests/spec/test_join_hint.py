#!/usr/bin/env python3
"""Check csframe's JOIN rules: the readable hint (02 section 11.1) and the answers to
a JOIN repeated through a join window (07 section 4, step 5).

Run from anywhere:  python3 -I tests/spec/test_join_hint.py
"""

import json
import os
import sys
from collections.abc import Callable
from typing import Any

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "spec", "tools"))

import csframe as cf  # noqa: E402

failures = 0


def check(ok: bool, what: str) -> None:
    global failures
    if not ok:
        print("FAIL:", what)
    failures += not ok


def raises(exc: type[BaseException], fn: Callable[..., Any], *args: Any) -> bool:
    try:
        fn(*args)
    except exc:
        return True
    except Exception as e:  # the wrong exception is a failure too
        print("  raised", type(e).__name__, e)
        return False
    return False


with open(os.path.join(ROOT, "spec", "vectors", "frame-v1.json")) as f:
    INPUTS = json.load(f)["inputs"]
KEYS = cf.keys_from(bytes.fromhex(INPUTS["k_root"]), bytes.fromhex(INPUTS["dev_eui"]))
PT = bytes([cf.UF_TIME_UNSURE]) + bytes(32)
TAG1 = cf.bootstrap_tag(KEYS.k_dev_tag, 1)


def join(fcnt: int = 1, hint: bytes = b"") -> bytes:
    return cf.seal(KEYS, cf.T_JOIN, cf.bootstrap_tag(KEYS.k_dev_tag, fcnt), fcnt, PT, hint)


def test_hint_format() -> None:
    check(cf.JOIN_HINT_MAX == 30, "JOIN_HINT_MAX is 30")
    check(cf.join_hint("CS.CONTACT-1") == b"CS.CONTACT-1", "profile only")
    check(cf.join_hint("CS.CONTACT-1", "Front door") == b"CS.CONTACT-1 Front door", "profile and label")
    check(cf.join_hint("ESPHOME", "x" * 40) == b"ESPHOME " + b"x" * 22, "label cut to 30 bytes")
    check(cf.join_hint("A" * 31, "door") == b"", "profile over 30 bytes gives no hint")
    check(cf.join_hint("A" * 30, "door") == b"A" * 30, "a 30-byte profile leaves no room for a label")
    check(cf.join_hint("ESPHOME", "") == b"ESPHOME", "empty label")


def test_hint_non_ascii() -> None:
    check(cf.join_hint("ESPHOME", "Küche") == b"ESPHOME K??che", "UTF-8 bytes become '?'")
    check(cf.join_hint("ESPHOME", "a\tb\x7f") == b"ESPHOME a?b?", "control bytes become '?'")
    check(cf.join_hint("ES\x01P") == b"ES?P", "a control byte in the profile becomes '?'")
    check(cf.join_hint("K\u00fc") == b"K??", "each UTF-8 byte of the profile becomes '?'")
    check(cf.join_hint("A" * 29, "door") == b"A" * 29, "29-byte profile: no room for a space and a label")


def test_join_round_trip() -> None:
    hint = cf.join_hint("CS.CONTACT-1", "Front door")
    f = join(1, hint)
    check(len(f) == 56 + 23 and f[14] == 23, "JOIN is 56 + H bytes with hint_len at 14")
    check(f[15:15 + 23] == hint, "hint in the clear after hint_len")
    check(cf.join_hint_of(f) == hint, "join_hint_of reads it")
    check(cf.open_frame(KEYS, f)[1] == PT, "open_frame opens it")
    g = bytearray(f)
    g[16] ^= 1
    check(raises(ValueError, cf.open_frame, KEYS, bytes(g)), "a changed hint byte fails the MIC")
    e = join(1)
    check(len(e) == 56 and e[14] == 0, "no hint: hint_len 0")
    check(cf.join_hint_of(e) == b"", "join_hint_of of an empty hint")
    check(cf.open_frame(KEYS, e)[1] == PT, "open_frame with an empty hint")
    check(len(join(1, b"x" * 30)) == 86, "the longest JOIN is the frame maximum")


def test_malformed_hint() -> None:
    f = bytearray(join(1))
    for bad in (31, 255):
        f[14] = bad
        check(cf.join_hint_of(bytes(f)) is None, f"hint_len {bad}: no hint")
        check(raises(ValueError, cf.open_frame, KEYS, bytes(f)), f"hint_len {bad}: rejected")
    short = join(1, b"y" * 10)[:15 + 10 + 8]
    check(cf.join_hint_of(short) is None, "frame shorter than the hint claims: no hint")
    check(raises(ValueError, cf.open_frame, KEYS, short), "frame shorter than the hint claims: rejected")
    data = cf.seal(KEYS, cf.T_DATA, TAG1, 1, b"\x00")
    check(cf.join_hint_of(data) is None, "not a JOIN: no hint")
    for bad_byte in (0x1B, 0x0A, 0x7F, 0xC3):  # ESC, newline, DEL, a UTF-8 lead byte
        g = bytearray(join(1, b"ESPHOME door"))
        g[15 + 8] = bad_byte
        check(cf.join_hint_of(bytes(g)) is None, f"hint byte {bad_byte:#x}: no hint")
        check(raises(ValueError, cf.open_frame, KEYS, bytes(g)), f"hint byte {bad_byte:#x}: rejected")


def test_hint_only_on_join() -> None:
    check(raises(ValueError, cf.seal, KEYS, cf.T_DATA, TAG1, 1, b"\x00", b"x"), "hint on DATA refused")
    check(raises(ValueError, cf.seal, KEYS, cf.T_JOIN, TAG1, 1, PT, b"x" * 31), "31-byte hint refused")


def test_sensor_pairing_hint() -> None:
    s = cf.SensorPairing(bytes.fromhex(INPUTS["k_root"]), bytes.fromhex(INPUTS["dev_eui"]))
    f = s.join(1, bytes.fromhex(INPUTS["sensor_ephemeral_private"]), b"ESPHOME door")
    check(cf.join_hint_of(f) == b"ESPHOME door", "SensorPairing.join carries the hint")


def test_join_answered_through_window() -> None:
    check(cf.JOIN_MEMORY_MS == 600_000 and cf.JOIN_ANSWER_GAP_MS == 4_000, "JOIN answer constants")
    c = cf.UplinkCollector(0)
    j = join(1)
    check(c.receive(j, 0)["answer"] is True, "first JOIN answered")
    for t in range(1, 20):  # every 30 s for nearly 10 minutes
        check(c.receive(j, t * 30_000)["answer"] is True, f"JOIN repeated at {t * 30} s answered")
    check(c.receive(j, 570_000 + 600_001)["answer"] is False,
          "JOIN forgotten 10 minutes after its latest copy: a replay")


def test_join_memory_follows_latest_copy() -> None:
    # A press at 590 s restarts the sensor's window: its repeats run past 600 s from the
    # first copy, and are still answered (07 section 4, step 5; 04 section 4.5).
    c = cf.UplinkCollector(0)
    j = join(1)
    times = [0, 4_000, 12_000, 30_000] + list(range(65_000, 590_000, 35_000)) + [590_000]
    times += [590_000 + k * 35_000 for k in range(1, 18)]
    answers = [c.receive(j, t)["answer"] for t in times]
    check(all(answers), f"every repeat answered while the window lasts: {answers.count(False)} not")


def test_join_answer_gap() -> None:
    c = cf.UplinkCollector(0)
    j = join(1)
    c.receive(j, 0)
    check(c.receive(j, 2_100)["answer"] is False, "a transmission under 4 s after the answer is not answered")
    check(c.receive(j, 4_200)["answer"] is True, "answered once 4 s have passed")


def test_other_types_keep_three_answers() -> None:
    c = cf.UplinkCollector(0)
    d = cf.seal(KEYS, cf.T_DATA_CONFIRMED, TAG1, 1, b"\x00")
    answers = [c.receive(d, t)["answer"] for t in (0, 5_000, 15_000, 35_000, 50_000)]
    check(answers == [True, True, True, True, False], f"DATA_CONFIRMED answers {answers}")
    c2 = cf.UplinkCollector(0)
    c2.receive(d, 0)
    check(c2.receive(d, 61_000)["answer"] is False, "DATA_CONFIRMED forgotten after 60 s")


def main() -> int:
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
    print("JOIN checks pass" if failures == 0 else f"{failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
