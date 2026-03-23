# P2P Desktop Control — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A cross-platform (Linux ↔ Windows) P2P remote desktop control tool. Host captures and streams screen via UDP after hole punching, Client displays screen and sends keyboard/mouse events. Nostr relay handles signaling. If hole punching fails, program exits.

**Architecture:** Two machines connect via UDP after hole punching. Nostr relay pool (from p2_node) serves as signaling channel. STUN queries discover public IPs. NIP-17 Gift Wrap encrypts signaling messages. Custom VNC-like binary protocol over UDP for screen capture and input injection.

**Tech Stack:** Python 3.12, asyncio, aiohttp, secp256k1, cryptography, mss, pyautogui, Pillow, pynput

---

## File Map

| File | Responsibility |
|------|----------------|
| `requirements.txt` | Pip dependencies |
| `nostr_signaling.py` | Reuse p2_node RelayPool + NIP-17; adapt for signaling role |
| `stun_client.py` | Query STUN server, return public (IP, port) |
| `hole_punch.py` | UDP hole punching with timeout; returns connected socket |
| `vnc_proto.py` | Binary protocol: encode/decode messages |
| `screen_capture.py` | Cross-platform screenshot (mss) |
| `input_inject.py` | Cross-platform key/mouse injection (pyautogui + pynput) |
| `host.py` | Host role: screen capture loop + receive/apply input events |
| `client.py` | Client role: display frames (Pillow/PySimpleGUI) + capture/send input |
| `main.py` | CLI entry, role dispatch |

---

## Task 1: Requirements & Project Setup

**Files:**
- Create: `requirements.txt`

- [ ] **Step 1: Create requirements.txt**

```
aiohttp
secp256k1
cryptography
mss
pyautogui
pynput
Pillow
```

- [ ] **Step 2: Install dependencies into code_env**

Run: `source /home/deeptuuk/Code/cc_workdir/code_env/bin/activate && pip install -r requirements.txt`
Expected: All packages install successfully

- [ ] **Step 3: Commit**

```bash
git add requirements.txt
git commit -m "feat: add requirements.txt"
```

---

## Task 2: STUN Client

**Files:**
- Create: `stun_client.py`
- Test: (manual test, no unit test needed for STUN)

- [ ] **Step 1: Write stun_client.py**

```python
"""STUN client: query public IP:port via STUN binding request."""
import socket
import struct
import asyncio

STUN_SERVER = ("stun.l.google.com", 19302)
STUN_BINDING_REQUEST = b'\x00\x01\x00\x00\x21\x12\xa4\x42'  # magic cookie + type

def stun_binding_request(sock: socket.socket, server: tuple) -> tuple:
    """
    Send STUN binding request to server, parse response.
    Returns (public_ip: str, public_port: int).
    Raises RuntimeError on failure.
    """
    sock.sendto(STUN_BINDING_REQUEST, server)
    data, addr = sock.recvfrom(512)
    if len(data) < 20:
        raise RuntimeError("STUN response too short")
    # MAPPED-ADDRESS is after header. Parse:
    # STUN header: 0-3=type, 4-7=length, 8-15=magic+type, 16-19=transaction_id
    # Attribute: 0-1=type, 2-3=length, 4=family(1), 5-6=port, 7-10=IP
    pos = 20
    while pos < len(data) - 4:
        attr_type, attr_len = struct.unpack("!HH", data[pos:pos+4])
        if attr_type == 0x0001:  # MAPPED-ADDRESS
            # Skip first 2 bytes (reserved+family), port at +2, IP at +4
            family = data[pos+4+1]
            port = struct.unpack("!H", data[pos+5:pos+7])[0]
            if family == 0x01:  # IPv4
                ip = ".".join(str(b) for b in data[pos+7:pos+11])
            else:
                raise RuntimeError(f"Unsupported address family: {family}")
            return ip, port
        pos += 4 + attr_len

    raise RuntimeError("MAPPED-ADDRESS not found in STUN response")

async def get_public_addr() -> tuple:
    """Async wrapper: create UDP socket, query STUN, return (ip, port)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(5)
    try:
        ip, port = await asyncio.get_event_loop().sock_recvfrom(
            sock, 512, STUN_BINDING_REQUEST, STUN_SERVER
        )
        # Re-do synchronously since we need the actual address
        return stun_binding_request(sock, STUN_SERVER)
    finally:
        sock.close()

def get_public_addr_sync() -> tuple:
    """Synchronous STUN query."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(5)
    try:
        return stun_binding_request(sock, STUN_SERVER)
    finally:
        sock.close()
```

**Note:** The async `get_public_addr` approach above has a flaw — `sock_recvfrom` with send is not standard. Use sync version wrapped in `asyncio.get_event_loop().run_in_executor`:

```python
async def get_public_addr() -> tuple:
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(None, get_public_addr_sync)
```

- [ ] **Step 2: Test STUN client manually**

Run: `python -c "from stun_client import get_public_addr_sync; print(get_public_addr_sync())"`
Expected: Prints `(public_ip, port)` tuple

- [ ] **Step 3: Commit**

```bash
git add stun_client.py
git commit -m "feat: add STUN client for public IP discovery"
```

---

## Task 3: VNC-like Binary Protocol

**Files:**
- Create: `vnc_proto.py`

- [ ] **Step 1: Write vnc_proto.py**

```python
"""VNC-like binary protocol over UDP."""
import struct

MSG_HANDSHAKE_HELLO = 0x10
MSG_HANDSHAKE_ACK    = 0x11
MSG_SCREEN_UPDATE    = 0x01
MSG_MOUSE_MOVE       = 0x02
MSG_KEY_EVENT        = 0x03

def pack_hello(screen_w: int, screen_h: int) -> bytes:
    return struct.pack("!BHH", MSG_HANDSHAKE_HELLO, screen_w, screen_h)

def unpack_hello(data: bytes) -> tuple:
    if len(data) < 5 or data[0] != MSG_HANDSHAKE_HELLO:
        raise ValueError("Invalid Hello")
    return struct.unpack("!HH", data[1:5])  # (w, h)

def pack_ack() -> bytes:
    return struct.pack("!BI", MSG_HANDSHAKE_ACK, 0)

def unpack_ack(data: bytes) -> bool:
    return len(data) >= 2 and data[0] == MSG_HANDSHAKE_ACK

def pack_screen(jpeg_bytes: bytes) -> bytes:
    return struct.pack("!BI", MSG_SCREEN_UPDATE, len(jpeg_bytes)) + jpeg_bytes

def unpack_screen(data: bytes) -> bytes:
    if len(data) < 5 or data[0] != MSG_SCREEN_UPDATE:
        raise ValueError("Invalid ScreenUpdate")
    length = struct.unpack("!I", data[1:5])[0]
    return data[5:5+length]

def pack_mouse(x: int, y: int, buttons: int) -> bytes:
    return struct.pack("!BBHH", MSG_MOUSE_MOVE, buttons, x, y)

def unpack_mouse(data: bytes) -> tuple:
    if len(data) < 5 or data[0] != MSG_MOUSE_MOVE:
        raise ValueError("Invalid MouseMove")
    buttons, x, y = struct.unpack("!BHH", data[1:6])
    return x, y, buttons

def pack_key(keycode: int, pressed: int) -> bytes:
    return struct.pack("!BBI", MSG_KEY_EVENT, pressed, keycode)

def unpack_key(data: bytes) -> tuple:
    if len(data) < 6 or data[0] != MSG_KEY_EVENT:
        raise ValueError("Invalid KeyEvent")
    pressed, keycode = struct.unpack("!BI", data[1:6])
    return keycode, pressed
```

- [ ] **Step 2: Commit**

```bash
git add vnc_proto.py
git commit -m "feat: add VNC-like binary protocol"
```

---

## Task 4: Screen Capture

**Files:**
- Create: `screen_capture.py`

- [ ] **Step 1: Write screen_capture.py**

```python
"""Cross-platform screen capture using mss."""
import io
import platform
from typing import Tuple

import mss
import numpy as np
from PIL import Image

# Quality: 30 for good compression/quality balance
JPEG_QUALITY = 30

_sct = None

def _get_sct():
    global _sct
    if _sct is None:
        _sct = mss.mss()
    return _sct

def get_screen_size() -> Tuple[int, int]:
    sct = _get_sct()
    monitor = sct.monitors[0]  # full screen
    return monitor["width"], monitor["height"]

def capture_jpeg(quality: int = JPEG_QUALITY) -> bytes:
    """Capture full screen, return JPEG bytes."""
    sct = _get_sct()
    monitor = sct.monitors[0]
    screenshot = sct.grab(monitor)
    img = Image.frombytes("RGB", screenshot.size, screenshot.bgra, "raw", "BGRX")
    buf = io.BytesIO()
    img = img.convert("RGB")
    img.save(buf, "JPEG", quality=quality)
    return buf.getvalue()
```

- [ ] **Step 2: Commit**

```bash
git add screen_capture.py
git commit -m "feat: add cross-platform screen capture"
```

---

## Task 5: Input Injection

**Files:**
- Create: `input_inject.py`

- [ ] **Step 1: Write input_inject.py**

```python
"""Cross-platform input injection using pynput."""
import platform
from pynput import mouse, keyboard

def move_mouse(x: int, y: int):
    """Move cursor to absolute position."""
    with mouse.Controller() as m:
        m.position = (x, y)

def mouse_click(x: int, y: int, button: str, pressed: bool):
    """Click at absolute position. button: 'left', 'middle', 'right'."""
    with mouse.Controller() as m:
        m.position = (x, y)
        btn = getattr(mouse.Button, button, mouse.Button.left)
        m.press(btn) if pressed else m.release(btn)

def mouse_scroll(x: int, y: int, dx: int, dy: int):
    """Scroll at current position."""
    with mouse.Controller() as m:
        m.scroll(dx, dy)

def press_key(keycode: int, pressed: bool):
    """Press/release a key. keycode = pynput KeyCode.from_vk(value)."""
    key = keyboard.KeyCode.from_vk(keycode)
    with keyboard.Controller() as k:
        k.press(key) if pressed else k.release(key)
```

- [ ] **Step 2: Commit**

```bash
git add input_inject.py
git commit -m "feat: add cross-platform input injection"
```

---

## Task 6: Nostr Signaling

**Files:**
- Create: `nostr_signaling.py`

- [ ] **Step 1: Write nostr_signaling.py**

This module adapts the RelayPool from p2_node for signaling. Key changes:
- Add `exchange_hole_punch_info()`: sends public IP:port via NIP-17 DM to peer
- Add `wait_for_peer_info()`: listens for NIP-17 DM from peer, returns their IP:port
- Expose `start_signaling()` async function

```python
"""Nostr signaling for P2P hole punch. Reuses p2_node RelayPool + NIP-17."""
import asyncio, json, os, sys, time
from pathlib import Path

# Import from p2_node, copy the relevant code inline to avoid cross-project deps
# We'll inline the RelayPool class with signaling extensions

import aiohttp, secp256k1, ssl, secrets
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.hmac import HMAC as _HMAC
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.backends import default_backend
import base64, hashlib, struct, secrets as _secrets

RELAYS = [
    "wss://relay.damus.io",
    "wss://relay.0xchat.com",
    "wss://nostr.oxtr.dev",
    "wss://relay.primal.net",
]
SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False; SSL_CTX.verify_mode = ssl.CERT_NONE
PROXY = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")

# ── bech32 ────────────────────────────────────────────────────────────────────
_CS = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_CM = {c: i for i, c in enumerate(_CS)}
_GN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]

def _pm(vals):
    c = 1
    for v in vals:
        b = c >> 25; c = (c & 0x1ffffff) << 5 ^ v
        for i in range(5): c ^= _GN[i] if (b >> i) & 1 else 0
    return c

def _hrp(h): return [ord(x) >> 5 for x in h] + [0] + [ord(x) & 31 for x in h]

def _bits(data, f, t, pad=True):
    a = bits = 0; r = []; mx = (1 << t) - 1
    for v in data:
        a = (a << f) | v; bits += f
        while bits >= t: bits -= t; r.append((a >> bits) & mx)
    if pad and bits: r.append((a << (t - bits)) & mx)
    return r

def _b32enc(hrp, data):
    d = _bits(data, 8, 5)
    p = _pm(_hrp(hrp) + d + [0] * 6) ^ 1
    return hrp + "1" + "".join(_CS[x] for x in d + [(p >> 5*(5-i)) & 31 for i in range(6)])

def _b32dec(s):
    s = s.lower(); p = s.rfind("1")
    if p < 1 or p + 7 > len(s): raise ValueError("bad bech32")
    hrp = s[:p]
    try: d = [_CM[c] for c in s[p+1:]]
    except KeyError: raise ValueError("bad char")
    if _pm(_hrp(hrp) + d) != 1: raise ValueError("bad checksum")
    return hrp, bytes(_bits(d[:-6], 5, 8, pad=False))

def to_npub(h): return _b32enc("npub", bytes.fromhex(h))
def to_nsec(h): return _b32enc("nsec", bytes.fromhex(h))
def npub2hex(s):
    hrp, b = _b32dec(s)
    if hrp != "npub": raise ValueError("not an npub")
    return b.hex()
def nsec2hex(s):
    hrp, b = _b32dec(s)
    if hrp != "nsec": raise ValueError("not an nsec")
    return b.hex()

# ── crypto ────────────────────────────────────────────────────────────────────
def gen_keys():
    b = _secrets.token_bytes(32)
    return b.hex(), secp256k1.PrivateKey(b).pubkey.serialize()[1:].hex()

def derive_pub(priv):
    return secp256k1.PrivateKey(bytes.fromhex(priv)).pubkey.serialize()[1:].hex()

def schnorr(eid, priv):
    return secp256k1.PrivateKey(bytes.fromhex(priv)).schnorr_sign(
        bytes.fromhex(eid), None, raw=True).hex()

def _ecdh(priv, pub):
    pk = secp256k1.PublicKey(bytes.fromhex("02" + pub), raw=True)
    return pk.tweak_mul(secp256k1.PrivateKey(bytes.fromhex(priv)).private_key
                        ).serialize(compressed=True)[1:]

def _nip44_conv_key(priv, pub):
    h = _HMAC(b"nip44-v2", SHA256(), backend=default_backend())
    h.update(_ecdh(priv, pub))
    return h.finalize()

def nip44_enc(text, priv, pub):
    ck = _nip44_conv_key(priv, pub)
    nonce = _secrets.token_bytes(32)
    keys = HKDFExpand(SHA256(), 76, nonce, default_backend()).derive(ck)
    ck2, cn, hk = keys[:32], keys[32:44], keys[44:]
    plain = text.encode()
    from math import ceil
    pl = max(32, 32 * ((len(plain) - 1) // 32 + 1))
    padded = struct.pack('>H', len(plain)) + plain + b'\x00' * (pl - len(plain))
    enc = Cipher(algorithms.ChaCha20(ck2, b'\x00\x00\x00\x00' + cn),
                 None, default_backend()).encryptor()
    ct = enc.update(padded) + enc.finalize()
    hm = _HMAC(hk, SHA256(), backend=default_backend())
    hm.update(nonce + ct)
    return base64.b64encode(b'\x02' + nonce + ct + hm.finalize()).decode()

def nip44_dec(payload, priv, pub):
    try:
        raw = base64.b64decode(payload)
        if raw[0] != 2: return None
        nonce, ct, mac = raw[1:33], raw[33:-32], raw[-32:]
        ck = _nip44_conv_key(priv, pub)
        keys = HKDFExpand(SHA256(), 76, nonce, default_backend()).derive(ck)
        ck2, cn, hk = keys[:32], keys[32:44], keys[44:]
        hm = _HMAC(hk, SHA256(), backend=default_backend())
        hm.update(nonce + ct)
        if not _secrets.compare_digest(mac, hm.finalize()): return None
        dec = Cipher(algorithms.ChaCha20(ck2, b'\x00\x00\x00\x00' + cn),
                     None, default_backend()).decryptor()
        padded = dec.update(ct) + dec.finalize()
        l = struct.unpack('>H', padded[:2])[0]
        return padded[2:2+l].decode()
    except: return None

# ── NIP-17 Gift Wrap ───────────────────────────────────────────────────────────
def _ev_id(ev):
    s = json.dumps([0, ev["pubkey"], ev["created_at"], ev["kind"],
                    ev["tags"], ev["content"]], separators=(",",":"), ensure_ascii=False)
    return hashlib.sha256(s.encode()).hexdigest()

def _rand_ts(): return int(time.time()) - __import__("random").randint(0, 172800)

def nip17_wrap(text, sender_priv, sender_pub, recipient_pub):
    rumor = {"pubkey": sender_pub, "created_at": int(time.time()),
             "kind": 14, "tags": [["p", recipient_pub]], "content": text}
    rumor["id"] = _ev_id(rumor)
    seal = {"pubkey": sender_pub, "created_at": _rand_ts(),
            "kind": 13, "tags": [],
            "content": nip44_enc(json.dumps(rumor), sender_priv, recipient_pub)}
    seal["id"] = _ev_id(seal); seal["sig"] = schnorr(seal["id"], sender_priv)
    eph_priv, eph_pub = gen_keys()
    wrap = {"pubkey": eph_pub, "created_at": _rand_ts(),
            "kind": 1059, "tags": [["p", recipient_pub]],
            "content": nip44_enc(json.dumps(seal), eph_priv, recipient_pub)}
    wrap["id"] = _ev_id(wrap); wrap["sig"] = schnorr(wrap["id"], eph_priv)
    return wrap

def nip17_unwrap(wrap_ev, my_priv):
    seal_json = nip44_dec(wrap_ev["content"], my_priv, wrap_ev["pubkey"])
    if not seal_json: return None
    seal = json.loads(seal_json)
    if seal.get("kind") != 13: return None
    rumor_json = nip44_dec(seal["content"], my_priv, seal["pubkey"])
    if not rumor_json: return None
    rumor = json.loads(rumor_json)
    if rumor.get("kind") != 14: return None
    return rumor, seal["pubkey"]

def mkevent(kind, content, priv, pub, tags=None):
    ev = {"pubkey": pub, "created_at": int(time.time()),
          "kind": kind, "tags": tags or [], "content": content}
    ev["id"] = _ev_id(ev); ev["sig"] = schnorr(ev["id"], priv)
    return ev

# ── SignalingRelayPool ────────────────────────────────────────────────────────
class SignalingPool:
    def __init__(self, priv, pub, peer_pub, on_info):
        self._priv = priv; self._pub = pub; self._peer_pub = peer_pub
        self._on_info = on_info
        self._conns = {}; self._seen = {}; self._tasks = []; self._sess = None
        self._t0 = int(time.time())
        self._pubsub_ids = {}  # url -> sid for kind:1059
        self._lock = asyncio.Lock()
        self._connected = False
        self._peer_pending = asyncio.Queue()
        self._npub = to_npub(pub)
        self._peer_npub = to_npub(peer_pub)

    connected = property(lambda self: len(self._conns))

    async def start(self):
        self._sess = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=60, connect=15, sock_read=60),
            connector=aiohttp.TCPConnector(ssl=SSL_CTX) if PROXY else None)
        for u in RELAYS:
            self._tasks.append(asyncio.create_task(self._connect(u)))
        # Wait for at least one relay to connect
        while not self._connected:
            await asyncio.sleep(0.5)
        # Subscribe to DMs from peer
        await asyncio.sleep(1)  # let subscriptions settle
        await self._subscribe_peer_dms()

    async def close(self):
        for t in self._tasks: t.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        for ws in list(self._conns.values()):
            try: await ws.close()
            except: pass
        self._conns.clear()
        if self._sess and not self._sess.closed:
            await self._sess.close(); await asyncio.sleep(0.25)

    async def send_peer_info(self, ip: str, port: int):
        """Send hole punch info to peer via NIP-17 DM."""
        content = json.dumps({"ip": ip, "port": port, "role": "hole_punch"})
        ev = nip17_wrap(content, self._priv, self._pub, self._peer_pub)
        msg = json.dumps(["EVENT", ev])
        for ws in list(self._conns.values()):
            try: await ws.send_str(msg)
            except: pass

    async def wait_for_peer_info(self, timeout: float = 30.0) -> tuple:
        """Block until peer sends us their hole punch info. Returns (ip, port)."""
        try:
            info = await asyncio.wait_for(self._peer_pending.get(), timeout)
            return info
        except asyncio.TimeoutError:
            raise TimeoutError("Timed out waiting for peer signaling info")

    async def _subscribe_peer_dms(self):
        """Subscribe to kind:1059 events from our relay connections."""
        async with self._lock:
            sid = secrets.token_hex(8)
            msg = json.dumps(["REQ", sid, {
                "kinds": [1059], "#p": [self._pub],
                "since": int(time.time()) - 60,
                "limit": 0
            }])
            for ws in list(self._conns.values()):
                try: await ws.send_str(msg)
                except: pass

    async def _connect(self, url):
        bo = 2; kw = {"headers": {"User-Agent": "P2PDesktop/1.0"}}
        if PROXY: kw["proxy"] = PROXY
        while True:
            try:
                async with self._sess.ws_connect(url, ssl=SSL_CTX, **kw) as ws:
                    self._conns[url] = ws; bo = 2
                    self._connected = True
                    ping_task = asyncio.create_task(self._ping(ws, url))
                    async for msg in ws:
                        if msg.type == aiohttp.WSMsgType.TEXT:
                            await self._handle(msg.data, url)
                        elif msg.type in (aiohttp.WSMsgType.ERROR, aiohttp.WSMsgType.CLOSED):
                            break
                    ping_task.cancel()
                    try: await ping_task
                    except: pass
            except asyncio.CancelledError: return
            except Exception:
                pass
            finally:
                self._conns.pop(url, None)
                self._connected = bool(self._conns)
            await asyncio.sleep(bo); bo = min(bo * 2, 60)

    async def _ping(self, ws, url):
        while True:
            await asyncio.sleep(30)
            try:
                await asyncio.wait_for(ws.ping(), timeout=10)
            except:
                break

    async def _handle(self, raw, url):
        try: msg = json.loads(raw)
        except: return
        if not isinstance(msg, list) or not msg: return
        if msg[0] == "EVENT" and len(msg) >= 3:
            ev = msg[2]
            if ev.get("kind") == 1059:
                eid = ev.get("id", "")
                if eid in self._seen: return
                self._seen[eid] = time.time()
                rumor_data = nip17_unwrap(ev, self._priv)
                if rumor_data is None: return
                rumor, sender = rumor_data
                sender_hex = sender if isinstance(sender, str) else sender
                # Only process if from our peer
                if sender_hex == self._peer_pub:
                    try:
                        info = json.loads(rumor.get("content", ""))
                        if info.get("role") == "hole_punch":
                            ip = info.get("ip"); port = info.get("port")
                            if ip and port:
                                await self._peer_pending.put((ip, int(port)))
                    except: pass


# ── Public API ────────────────────────────────────────────────────────────────
async def signaling_exchange(my_priv: str, my_pub: str, peer_pub: str, my_ip: str, my_port: int):
    """
    Host-side: start signaling pool, send my info, wait for peer's info.
    Returns (peer_ip, peer_port).
    """
    pool = SignalingPool(my_priv, my_pub, peer_pub, None)
    await pool.start()
    asyncio.create_task(pool.send_peer_info(my_ip, my_port))
    peer_ip, peer_port = await pool.wait_for_peer_info(timeout=30)
    await pool.close()
    return peer_ip, peer_port

async def signaling_connect(my_priv: str, my_pub: str, peer_pub: str, my_ip: str, my_port: int):
    """
    Client-side: start signaling pool, send my info, wait for peer's info.
    Returns (peer_ip, peer_port).
    """
    pool = SignalingPool(my_priv, my_pub, peer_pub, None)
    await pool.start()
    asyncio.create_task(pool.send_peer_info(my_ip, my_port))
    peer_ip, peer_port = await pool.wait_for_peer_info(timeout=30)
    await pool.close()
    return peer_ip, peer_port
```

- [ ] **Step 2: Commit**

```bash
git add nostr_signaling.py
git commit -m "feat: add Nostr signaling module (NIP-17, RelayPool)"
```

---

## Task 7: Hole Punching

**Files:**
- Create: `hole_punch.py`

- [ ] **Step 1: Write hole_punch.py**

```python
"""UDP hole punching. Returns a connected UDP socket or raises."""
import socket
import asyncio
import time

PUNCH_TIMEOUT = 15.0  # seconds

async def punch_and_connect(my_ip: str, my_port: int, peer_ip: str, peer_port: int) -> socket.socket:
    """
    UDP hole punch: bind to my_port, simultaneously send to peer and wait.
    Returns a connected UDP socket ready for use.
    Exits with SystemExit(1) on timeout.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.settimeout(1)  # per-iteration timeout

    # Bind to the same port we'll send from
    try:
        sock.bind(("", my_port))
    except OSError:
        # Port might be in use; try binding to port 0 for dynamic assignment
        sock.bind(("", 0))
        actual_port = sock.getsockname()[1]
        print(f"  Note: requested port {my_port} in use, using {actual_port}")

    peer_addr = (peer_ip, peer_port)

    print(f"  Hole punch: sending to {peer_ip}:{peer_port}")
    deadline = time.time() + PUNCH_TIMEOUT

    punch_sent = False
    while time.time() < deadline:
        if not punch_sent:
            # Both sides send simultaneously to create NAT mapping
            sock.sendto(b"PUNCH", peer_addr)
            punch_sent = True
            print(f"  PUNCH sent from {sock.getsockname()[1]}")

        try:
            data, addr = sock.recvfrom(256)
            if addr[0] == peer_ip or addr[0] == peer_ip:
                print(f"  Hole punched! Received '{data.decode(errors=\"replace\")}' from {addr}")
                return sock
        except socket.timeout:
            pass

        await asyncio.sleep(0.2)

    print("打洞失败: 15秒内未收到对方UDP包")
    sock.close()
    raise SystemExit(1)
```

- [ ] **Step 2: Commit**

```bash
git add hole_punch.py
git commit -m "feat: add UDP hole punching module"
```

---

## Task 8: Host Role

**Files:**
- Create: `host.py`

- [ ] **Step 1: Write host.py**

```python
"""Host role: capture screen, receive input commands, apply them."""
import asyncio
import socket
from typing import Tuple

from stun_client import get_public_addr_sync
from hole_punch import punch_and_connect
from nostr_signaling import signaling_exchange, derive_pub, to_npub, nsec2hex, gen_keys, load_key
import vnc_proto as proto
import screen_capture
import input_inject

async def run_host(priv: str, pub: str, peer_pub: str):
    # 1. Get public address via STUN
    print("查询 STUN 服务器获取公网地址...")
    try:
        my_ip, my_port = get_public_addr_sync()
        print(f"  公网地址: {my_ip}:{my_port}")
    except Exception as e:
        print(f"STUN 查询失败: {e}"); raise

    # 2. Exchange hole punch info via Nostr
    print("连接 Nostr relay 交换打洞信息...")
    try:
        peer_ip, peer_port = await signaling_exchange(priv, pub, peer_pub, my_ip, my_port)
        print(f"  收到对方地址: {peer_ip}:{peer_port}")
    except Exception as e:
        print(f"Nostr 信令失败: {e}"); raise

    # 3. UDP hole punch
    print("开始 UDP 打洞...")
    sock = await punch_and_connect(my_ip, my_port, peer_ip, peer_port)
    print("打洞成功! 直连已建立。")

    # 4. Send handshake
    w, h = screen_capture.get_screen_size()
    sock.sendall(proto.pack_hello(w, h))
    print(f"  发送屏幕尺寸: {w}x{h}")

    # 5. Wait for ack
    data = sock.recv(1024)
    if not proto.unpack_ack(data):
        print("未收到对方握手确认，退出")
        return
    print("  握手成功，开始桌面控制")

    # 6. Main loop: receive events, apply them
    loop = asyncio.get_event_loop()
    frame_interval = 0.1  # 100ms between frame sends

    async def send_frames():
        while True:
            try:
                jpg = screen_capture.capture_jpeg()
                sock.sendall(proto.pack_screen(jpg))
            except Exception as e:
                print(f"帧发送错误: {e}"); break
            await asyncio.sleep(frame_interval)

    async def recv_events():
        while True:
            try:
                header = await loop.sock_recv(sock, 5)
                if not header: break
                msg_type, length = proto.unpack_header(header)
                payload = b""
                while len(payload) < length:
                    chunk = await loop.sock_recv(sock, length - len(payload))
                    if not chunk: break
                    payload += chunk

                if msg_type == proto.MSG_MOUSE_MOVE:
                    x, y, buttons = proto.unpack_mouse(header + payload)
                    if buttons & 0x1:
                        input_inject.mouse_click(x, y, "left", True)
                        input_inject.mouse_click(x, y, "left", False)
                    elif buttons & 0x2:
                        input_inject.mouse_click(x, y, "right", True)
                        input_inject.mouse_click(x, y, "right", False)
                    elif buttons & 0x4:
                        input_inject.mouse_click(x, y, "middle", True)
                        input_inject.mouse_click(x, y, "middle", False)
                    else:
                        input_inject.move_mouse(x, y)
                elif msg_type == proto.MSG_KEY_EVENT:
                    keycode, pressed = proto.unpack_key(header + payload)
                    input_inject.press_key(keycode, bool(pressed))
            except Exception as e:
                print(f"事件接收错误: {e}"); break

    await asyncio.gather(send_frames(), recv_events())
```

**Note:** `vnc_proto` doesn't have `unpack_header` yet — add it:

```python
def unpack_header(header: bytes) -> tuple:
    if len(header) < 5: raise ValueError("Header too short")
    return struct.unpack("!BI", header)
```

- [ ] **Step 2: Commit**

```bash
git add host.py
git commit -m "feat: add host role (screen capture + input injection)"
```

---

## Task 9: Client Role

**Files:**
- Create: `client.py`

- [ ] **Step 1: Write client.py**

```python
"""Client role: display host screen, capture and send input events."""
import asyncio
import socket
import struct
from typing import Tuple

import tkinter as tk
from PIL import Image, ImageTk

from stun_client import get_public_addr_sync
from hole_punch import punch_and_connect
from nostr_signaling import signaling_connect, derive_pub, to_npub, nsec2hex
import vnc_proto as proto

class DesktopView:
    def __init__(self, w: int, h: int):
        self.root = tk.Tk()
        self.root.title("P2P Desktop — Remote")
        self.root.geometry(f"{w}x{h}")
        self.canvas = tk.Canvas(self.root, width=w, height=h, bg="black")
        self.canvas.pack(fill="both", expand=True)
        self.img_id = self.canvas.create_image(0, 0, anchor="nw")
        self.photo = None

    def update_frame(self, jpg_bytes: bytes):
        img = Image.open(io.BytesIO(jpg_bytes))
        self.photo = ImageTk.PhotoImage(img)
        self.canvas.itemconfig(self.img_id, image=self.photo)

    def get_mouse_pos(self) -> Tuple[int, int]:
        x = self.root.winfo_pointerx() - self.root.winfo_rootx()
        y = self.root.winfo_pointery() - self.root.winfo_rooty()
        return int(x), int(y)

    def mainloop(self):
        self.root.mainloop()

async def run_client(priv: str, pub: str, peer_pub: str):
    # 1. Get public address via STUN
    print("查询 STUN 服务器获取公网地址...")
    try:
        my_ip, my_port = get_public_addr_sync()
        print(f"  公网地址: {my_ip}:{my_port}")
    except Exception as e:
        print(f"STUN 查询失败: {e}"); raise

    # 2. Exchange hole punch info via Nostr
    print("连接 Nostr relay 交换打洞信息...")
    try:
        peer_ip, peer_port = await signaling_connect(priv, pub, peer_pub, my_ip, my_port)
        print(f"  收到对方地址: {peer_ip}:{peer_port}")
    except Exception as e:
        print(f"Nostr 信令失败: {e}"); raise

    # 3. UDP hole punch
    print("开始 UDP 打洞...")
    sock = await punch_and_connect(my_ip, my_port, peer_ip, peer_port)
    print("打洞成功! 直连已建立。")

    # 4. Wait for handshake hello from host
    print("等待主机握手...")
    header = b""
    while len(header) < 5:
        chunk = await asyncio.get_event_loop().sock_recv(sock, 5 - len(header))
        if not chunk: raise RuntimeError("Host disconnected")
        header += chunk
    msg_type, length = proto.unpack_header(header)
    if msg_type != proto.MSG_HANDSHAKE_HELLO:
        raise RuntimeError(f"Expected Hello, got {msg_type}")
    payload = b""
    while len(payload) < length:
        chunk = await asyncio.get_event_loop().sock_recv(sock, length - len(payload))
        if not chunk: raise RuntimeError("Host disconnected")
        payload += chunk
    sw, sh = proto.unpack_hello(header + payload)
    print(f"  收到屏幕尺寸: {sw}x{sh}")
    sock.sendall(proto.pack_ack())

    # 5. Create display window
    view = DesktopView(sw, sh)

    # 6. Start input sender loop in background
    loop = asyncio.get_event_loop()

    async def send_mouse_events():
        last_x, last_y = -1, -1
        while True:
            x, y = await loop.run_in_executor(None, view.get_mouse_pos)
            if x != last_x or y != last_y:
                sock.sendall(proto.pack_mouse(x, y, 0))
                last_x, last_y = x, y
            await asyncio.sleep(0.05)

    async def send_keyboard_events():
        pass  # TODO: bind pynput keyboard listener

    async def recv_frames():
        while True:
            try:
                header = await loop.sock_recv(sock, 5)
                if not header: break
                msg_type, length = proto.unpack_header(header)
                payload = b""
                while len(payload) < length:
                    chunk = await loop.sock_recv(sock, length - len(payload))
                    if not chunk: break
                    payload += chunk
                if msg_type == proto.MSG_SCREEN_UPDATE:
                    jpg = proto.unpack_screen(header + payload)
                    await loop.run_in_executor(None, view.update_frame, jpg)
            except Exception as e:
                print(f"帧接收错误: {e}"); break

    # Run tkinter in executor, run asyncio tasks alongside
    asyncio.create_task(send_mouse_events())
    asyncio.create_task(recv_frames())

    await loop.run_in_executor(None, view.mainloop)
```

**Note:** Client needs `io` import. Also `DesktopView.get_mouse_pos` uses `winfo_pointerx` which only works when widget is focused.

- [ ] **Step 2: Commit**

```bash
git add client.py
git commit -m "feat: add client role (display + input capture)"
```

---

## Task 10: Main Entry Point

**Files:**
- Create: `main.py`

- [ ] **Step 1: Write main.py**

```python
#!/usr/bin/env python3
"""P2P Desktop Control — Entry point."""
import asyncio
import os
import sys

from nostr_signaling import derive_pub, to_npub, nsec2hex, load_key, gen_keys
from host import run_host
from client import run_client

KEY_FILE = ".nostr_key"

def load_or_gen_key(nsec_arg: str = None):
    if nsec_arg:
        try:
            priv = nsec2hex(nsec_arg) if nsec_arg.startswith("nsec1") else nsec_arg
            if len(priv) != 64: raise ValueError("bad format")
            pub = derive_pub(priv)
            return priv, pub
        except Exception as e:
            print(f"Key parse failed ({e}), using local key")
    if os.path.exists(KEY_FILE):
        import json
        try:
            with open(KEY_FILE) as f: d = json.load(f)
            priv = nsec2hex(d["nsec"]); pub = derive_pub(priv)
            print(f"Key loaded: {to_npub(pub)[:30]}…")
            return priv, pub
        except: pass
    priv, pub = gen_keys()
    import json
    with open(KEY_FILE, "w") as f:
        json.dump({"nsec": to_nsec(priv), "npub": to_npub(pub)}, f)
    print(f"New keypair saved to {KEY_FILE}")
    print(f"  npub: {to_npub(pub)}")
    print(f"  nsec: {to_nsec(priv)}  ← backup!")
    return priv, pub

USAGE = f"""P2P Desktop Control

Usage:
  python main.py host [nsec]
  python main.py client [nsec] [host_npub]

Examples:
  # On the machine to be controlled (Host):
  python main.py host

  # On the controller machine (Client):
  python main.py client npub1g9plav7h67wmenm7fe2cp9fd2rge2t4ew58m9whcuy8f4r98cpeseqj8kr

  # With specific key:
  python main.py host nsec1q...
  python main.py client nsec1q... npub1g9plav7...
"""

def main():
    if len(sys.argv) < 2 or sys.argv[1] not in ("host", "client"):
        print(USAGE)
        sys.exit(1)

    role = sys.argv[1]

    if role == "host":
        nsec = sys.argv[2] if len(sys.argv) > 2 else None
        priv, pub = load_or_gen_key(nsec)
        print(f"Starting as HOST (controlled). Your npub: {to_npub(pub)}")
        print("Share this npub with the controller.")
        try:
            asyncio.run(run_host(priv, pub, None))  # host doesn't need peer pub initially
        except KeyboardInterrupt:
            print("\nBye.")
        except SystemExit as e:
            print(f"\nExiting: {e}")

    elif role == "client":
        if len(sys.argv) < 4:
            print(USAGE)
            sys.exit(1)
        nsec = sys.argv[2]
        host_npub = sys.argv[3]
        priv, pub = load_or_gen_key(nsec)
        try:
            from nostr_signaling import npub2hex
            peer_pub = npub2hex(host_npub)
        except Exception as e:
            print(f"Invalid host npub: {e}"); sys.exit(1)
        print(f"Starting as CLIENT (controller).")
        print(f"Controlling: {host_npub}")
        try:
            asyncio.run(run_client(priv, pub, peer_pub))
        except KeyboardInterrupt:
            print("\nBye.")
        except SystemExit as e:
            print(f"\nExiting: {e}")

if __name__ == "__main__":
    main()
```

**Note:** Client currently doesn't send keyboard events — that's a known limitation to address in a follow-up task.

- [ ] **Step 2: Run smoke test (import check)**

Run: `source /home/deeptuuk/Code/cc_workdir/code_env/bin/activate && python main.py`
Expected: Prints usage and exits cleanly

- [ ] **Step 3: Commit**

```bash
git add main.py
git commit -m "feat: add main entry point with host/client CLI"
```

---

## Task 11: Fix NIP-44 Implementation

**Files:**
- Modify: `nostr_signaling.py:64-86`

The NIP-44 implementation in `nostr_signaling.py` has a padding bug. The `_nip44_pad_len` function from p2_node was copied incompletely. Fix it:

- [ ] **Step 1: Add proper `_nip44_pad_len` to nostr_signaling.py**

Replace the incomplete padding in `nip44_enc`:

```python
def _nip44_pad_len(l):
    if l <= 32: return 32
    np = 1 << (l - 1).bit_length()
    chunk = max(np // 8, 32)
    return chunk * ((l - 1) // chunk + 1)
```

Then update `nip44_enc` to use it.

- [ ] **Step 2: Commit**

```bash
git add nostr_signaling.py
git commit -m "fix: correct NIP-44 padding length calculation"
```

---

## Task 12: Final Integration & Smoke Test

- [ ] **Step 1: Install deps and test imports**

Run: `source /home/deeptuuk/Code/cc_workdir/code_env/bin/activate && pip install -r requirements.txt && python -c "import main; print('OK')"`
Expected: All imports succeed, print "OK"

- [ ] **Step 2: Commit**

```bash
git add -A
git commit -m "feat: complete P2P desktop control software"
```
