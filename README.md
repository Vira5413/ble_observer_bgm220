<div align="center">

# BLE Observer (BGM220) for the Kinetic Switch

**The receiving side of a battery-free window sensor.**
It listens for the switch's encrypted Bluetooth LE message, proves it is genuine and new,
and turns an LED on when the window is closed and off when it is open.

<img src="docs/assets/observer-overview.png" width="860" alt="Diagram: the kinetic switch sends an encrypted BLE advertisement to a BGM220 Explorer Kit. Inside the kit, a passive scanner passes it to a format check, then AES-128-CCM verify and decrypt, then a replay check, then LED0 and NVM. The scanner also prints every step to the serial log.">

![Board](https://img.shields.io/badge/board-BGM220%20Explorer%20Kit-3e63dd)
![Security](https://img.shields.io/badge/security-AES--128--CCM-c4521a)
![Replay](https://img.shields.io/badge/replay%20protection-random%20ID-6a4ce2)
![Status](https://img.shields.io/badge/tested-on%20hardware-2ea44f)

</div>

---

## In 30 seconds

- **What it is.** The partner board for the [kinetic switch](https://github.com/Vira5413/Kinetic_switch). The switch has no battery and sends one short burst of radio packets each time the window moves. This board listens for them.
- **Why it matters.** Anyone can receive a Bluetooth advertisement. This observer only reacts to packets that carry the right cryptographic tag. Copies of an old packet are ignored, so nobody can fake or replay a "window closed".
- **What you see.** LED0 on = window closed, LED0 off = window open. The serial console shows each packet and what the observer decided.
- **Status.** Working on hardware with the encrypted switch firmware.

---

## How it works

Every advertisement the scanner hears goes through four checks. A packet changes the LED only if it passes all of them:

```mermaid
flowchart LR
  A["Advertisement<br/>received"] --> B{"Our format?<br/>24 bytes · FF02 · v1"}
  B -- no --> X1["ignore<br/>(other device)"]
  B -- yes --> C{"Tag valid?<br/>AES-128-CCM"}
  C -- no --> X2["ignore<br/>(forged, corrupted<br/>or wrong key)"]
  C -- yes --> D{"Random ID<br/>new?"}
  D -- no --> X3["ignore<br/>(same burst<br/>or replay)"]
  D -- yes --> E["LED0 = status<br/>save to NVM"]
```

1. **Format check.** Is it 24 bytes, with Silicon Labs company ID `FF 02` and packet version `01`? This is only a quick filter. Anyone could copy it.
2. **Verify and decrypt.** The observer rebuilds the 13-byte nonce from the sender's address and the packet's random ID, then runs AES-128-CCM with the shared key. The decrypt succeeds only if the 8-byte tag matches. That proves the packet came from a device with the key and that no byte was changed.
3. **Replay check.** The switch repeats each packet many times on channels 37, 38 and 39 until its energy runs out. The observer remembers the last 16 random IDs. A repeat is ignored, so one press is acted on once and a recorded packet can't be played back later.
4. **Act.** LED0 follows the decrypted status. The state is saved to flash (NVM) only when it changes, so it survives a reset without wearing the flash.

### One real packet, decoded

<img src="docs/assets/packet-decode.svg" width="100%" alt="One real packet from the log, byte by byte: flags 02 01 06, length and type 14 FF, company and version FF 02 01, random ID 47 E2 FC B1 B8 0E 13, encrypted status A9, tag 64 C9 7A C6 85 7E 66 61. Company and version form the AAD; the sender address plus the random ID form the nonce; AES-128-CCM checks the tag and decrypts A9 to status 0x01, window closed, LED on.">

---

## Results: real serial log

One press (window closes), then a release (window opens) with a repeated packet from the same burst ignored:

```text
>>> [322147] Switch E4:06:BF:73:4F:40, channel: 39, rssi: -51
    raw adv data : 02010614ffff020147e2fcb1b80e13a964c97ac6857e6661
    random ID    : 47e2fcb1b80e13
    ciphertext   : a9
    tag          : 64c97ac6857e6661
    decrypt OK, tag valid, status = 0x01 (held)
    ACCEPTED -> LED ON
---------------------------------
>>> [365625] Switch E4:06:BF:73:4F:40, channel: 38, rssi: -48
    raw adv data : 02010614ffff0201e8b749f22da174a480e2058e15af9b7c
    random ID    : e8b749f22da174
    ciphertext   : a4
    tag          : 80e2058e15af9b7c
    decrypt OK, tag valid, status = 0x00 (released)
    ACCEPTED -> LED OFF
---------------------------------
>>> [366671] Switch E4:06:BF:73:4F:40, channel: 39, rssi: -52
    raw adv data : 02010614ffff0201e8b749f22da174a480e2058e15af9b7c
    ...
    decrypt OK, tag valid, status = 0x00 (released)
    random ID already seen -> same burst or replay, ignored
```

**The same status never looks the same on air.** These six presses come from the same log. The plain status is only `0x00` or `0x01`, but every press produces a different random ID, ciphertext and tag:

| Press | Random ID | Ciphertext | Tag | Decrypted status |
|---|---|---|---|---|
| 1 | `47e2fcb1b80e13` | `a9` | `64c97ac6857e6661` | `0x01` closed |
| 2 | `e8b749f22da174` | `a4` | `80e2058e15af9b7c` | `0x00` open |
| 3 | `5f2de4a8ec3a23` | `0b` | `b3479d4cd4105a04` | `0x01` closed |
| 4 | `7324a36c4b4f52` | `89` | `dff2a85e9d82818e` | `0x00` open |
| 5 | `ece5b27a66eaff` | `00` | `49fba0f118e97dca` | `0x01` closed |
| 6 | `a7c5223501b948` | `bb` | `ac6daf236f915b01` | `0x00` open |

An eavesdropper can't tell open from closed by looking at the bytes, and can't make a valid packet without the key.

---

## What changed from the Silicon Labs example

| | Silicon Labs observer | This observer |
|---|---|---|
| **Finds the switch by** | Its name, `"EH Switch"` | Exact packet format, then the cryptographic tag |
| **Trusts a packet** | Always | Only if the AES-128-CCM tag is valid |
| **Stops repeats with** | A 1-second timer | A history of the last 16 random IDs |
| **LED** | Simulated light bulb | Follows the decrypted status: on = closed, off = open |
| **Serial output** | Device, channel and RSSI | Raw bytes, random ID, ciphertext, tag and the decision |
| **Key use** | – | Imported as decrypt-only, so the observer can't create packets |

The unencrypted "EH Sensor" from the original example is still recognised and logged.

---

## Limitations and next steps

- **The replay history lives in RAM.** It is lost on reset and holds 16 IDs. A packet recorded before a reset could be accepted once more afterwards. Storing a counter or the history in flash is a possible next step.
- **The key is fixed in both firmwares.** There's no pairing yet. A pairing button on the custom switch PCB is planned for that.
- **Home Assistant.** This observer drives an LED. Forwarding the verified state to Home Assistant is a possible next step.

---

## Build and run

- **Hardware:** BGM220 Explorer Kit (BRD4314A).
- **Software:** Simplicity Studio 5, Simplicity SDK 2025.6.3.
- **Key:** create `secret_key.h` in the project root with the **same** key as the switch. The file is git-ignored.
  ```c
  static const uint8_t my_key_bytes[16] = { /* same 16 bytes as the switch */ };
  ```
- **Run:** build, flash, then open the board's serial console (VCOM). Press the switch and watch the log and LED0.

**More:**
- [Kinetic switch firmware and PCB](https://github.com/Vira5413/Kinetic_switch)
- [Original Silicon Labs README](docs/silabs-example-setup.md)

---

## Credits

Based on Silicon Labs' **Bluetooth – SoC Energy Harvesting Application Observer** example
([SiliconLabs/energy_harvesting_applications](https://github.com/SiliconLabs/energy_harvesting_applications)), Zlib licence, as stated in the source headers.
