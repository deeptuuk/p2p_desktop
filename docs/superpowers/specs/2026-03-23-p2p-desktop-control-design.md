# P2P Desktop Control — Design Spec

**Date:** 2026-03-23
**Status:** Draft

## Overview

A cross-platform (Linux ↔ Windows) peer-to-peer remote desktop control tool. Two machines connect directly via UDP after hole punching, using Nostr relays as signaling. The control side can view the host's screen and send keyboard/mouse events.

If UDP hole punching fails, the program exits cleanly.

## Architecture

```
[Host] ←──── UDP direct (hole punched) ────→ [Client]
   ↑                                         ↑
   │  Nostr Relay (NIP-17 signaling)         │
   └──────── exchange STUN IP:Port info ─────┘
```

**Connection Flow:**
1. Both Host and Client connect to Nostr relay pool (reuse p2_node RelayPool + NIP-17 Gift Wrap)
2. Each queries a public STUN server for their public IP:Port
3. Exchange hole-punch info via NIP-17 encrypted messages
4. Both sides simultaneously send UDP packets to each other's public address
5. Success → VNC-like direct UDP connection; Failure → sys.exit(1)

## Roles

```bash
# Host (controlled side — runs on Linux or Windows)
python main.py host [nsec]

# Client (controller side — needs host's npub)
python main.py client [nsec] [host_npub]
```

## Network Layer

- **Signaling:** Nostr RelayPool + NIP-17 Gift Wrap (from p2_node)
- **STUN:** `stun.l.google.com:19302` for public address discovery
- **Hole Punching:** Simultaneous UDP sends to each other's public IP:Port
- **Timeout:** 15 seconds — print "Hole punching failed" and exit

## VNC-like Control Protocol

Simple binary protocol over UDP socket:

```
[1 byte: type] [4 bytes: length] [N bytes: payload]

Types:
  0x01 - ScreenUpdate   (JPEG-compressed screen frame)
  0x02 - MouseMove      (x: uint16, y: uint16, buttons: uint8)
  0x03 - KeyEvent       (keycode: uint32, pressed: uint8)
  0x10 - HandshakeHello (screen_w: uint16, screen_h: uint16)
  0x11 - HandshakeAck
```

Frame strategy: screenshot every 100ms or on screen change, JPEG-compress and send.

## Screen Capture

| Platform | Library |
|----------|---------|
| Linux | `mss` |
| Windows | `mss` |

## Input Injection

| Platform | Library |
|----------|---------|
| Linux | `pyautogui` (+ `uinput` kernel module, needs root) |
| Windows | `pyautogui` + `pywin32` |

## Project Structure

```
p2p_desktop/
├── main.py               # Entry point, CLI argument parsing
├── stun_client.py        # STUN address query
├── hole_punch.py         # UDP hole punching logic
├── vnc_proto.py          # VNC-like protocol definitions
├── host.py               # Host role: capture screen, receive control
├── client.py             # Client role: display screen, send input
├── nostr_signaling.py    # Reuse p2_node Nostr signaling
├── screen_capture.py     # Cross-platform screen capture
├── input_inject.py       # Cross-platform input injection
├── requirements.txt      # Dependencies
└── docs/superpowers/specs/   # Design specs
```

## Dependencies

```
aiohttp
secp256k1
cryptography
mss
pyautogui
Pillow
```

## Exit Conditions

- Hole punching timeout (15s, no packet received from peer) → print error → sys.exit(1)
- Nostr connection failure → print error → sys.exit(1)
