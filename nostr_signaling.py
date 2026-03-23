"""Nostr signaling for P2P hole punch. Reuses p2_node RelayPool + NIP-17."""
import asyncio
import base64
import hashlib
import json
import os
import secrets
import struct
import time

import aiohttp
import secp256k1
import ssl
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.hmac import HMAC
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

RELAYS = [
    "wss://relay.damus.io",
    "wss://relay.0xchat.com",
    "wss://nostr.oxtr.dev",
    "wss://relay.primal.net",
]
SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE
PROXY = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")

# ── bech32 ────────────────────────────────────────────────────────────────────
_CS = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_CM = {c: i for i, c in enumerate(_CS)}
_GN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]


def _pm(vals):
    c = 1
    for v in vals:
        b = c >> 25
        c = (c & 0x1ffffff) << 5 ^ v
        for i in range(5):
            c ^= _GN[i] if (b >> i) & 1 else 0
    return c


def _hrp(h):
    return [ord(x) >> 5 for x in h] + [0] + [ord(x) & 31 for x in h]


def _bits(data, f, t, pad=True):
    a = bits = 0
    r = []
    mx = (1 << t) - 1
    for v in data:
        a = (a << f) | v
        bits += f
        while bits >= t:
            bits -= t
            r.append((a >> bits) & mx)
    if pad and bits:
        r.append((a << (t - bits)) & mx)
    return r


def _b32enc(hrp, data):
    d = _bits(data, 8, 5)
    p = _pm(_hrp(hrp) + d + [0] * 6) ^ 1
    return hrp + "1" + "".join(_CS[x] for x in d + [(p >> 5 * (5 - i)) & 31 for i in range(6)])


def _b32dec(s):
    s = s.lower()
    p = s.rfind("1")
    if p < 1 or p + 7 > len(s):
        raise ValueError("bad bech32")
    hrp = s[:p]
    try:
        d = [_CM[c] for c in s[p + 1 :]]
    except KeyError:
        raise ValueError("bad char")
    if _pm(_hrp(hrp) + d) != 1:
        raise ValueError("bad checksum")
    return hrp, bytes(_bits(d[:-6], 5, 8, pad=False))


def to_npub(h):
    return _b32enc("npub", bytes.fromhex(h))


def to_nsec(h):
    return _b32enc("nsec", bytes.fromhex(h))


def npub2hex(s):
    hrp, b = _b32dec(s)
    if hrp != "npub":
        raise ValueError("not an npub")
    return b.hex()


def nsec2hex(s):
    hrp, b = _b32dec(s)
    if hrp != "nsec":
        raise ValueError("not an nsec")
    return b.hex()


# ── crypto ────────────────────────────────────────────────────────────────────
def gen_keys():
    b = secrets.token_bytes(32)
    return b.hex(), secp256k1.PrivateKey(b).pubkey.serialize()[1:].hex()


def derive_pub(priv):
    return secp256k1.PrivateKey(bytes.fromhex(priv)).pubkey.serialize()[1:].hex()


def schnorr(eid, priv):
    return secp256k1.PrivateKey(bytes.fromhex(priv)).schnorr_sign(
        bytes.fromhex(eid), None, raw=True
    ).hex()


def _ecdh(priv, pub):
    pk = secp256k1.PublicKey(bytes.fromhex("02" + pub), raw=True)
    return pk.tweak_mul(
        secp256k1.PrivateKey(bytes.fromhex(priv)).private_key
    ).serialize(compressed=True)[1:]


def _nip44_conv_key(priv, pub):
    h = HMAC(b"nip44-v2", SHA256(), backend=default_backend())
    h.update(_ecdh(priv, pub))
    return h.finalize()


def _nip44_pad_len(l):
    if l <= 32:
        return 32
    np = 1 << (l - 1).bit_length()
    chunk = max(np // 8, 32)
    return chunk * ((l - 1) // chunk + 1)


def nip44_enc(text, priv, pub):
    ck = _nip44_conv_key(priv, pub)
    nonce = secrets.token_bytes(32)
    keys = HKDFExpand(SHA256(), 76, nonce, default_backend()).derive(ck)
    ck2, cn, hk = keys[:32], keys[32:44], keys[44:]
    plain = text.encode()
    pl = _nip44_pad_len(len(plain))
    padded = struct.pack(">H", len(plain)) + plain + b"\x00" * (pl - len(plain))
    enc = Cipher(
        algorithms.ChaCha20(ck2, b"\x00\x00\x00\x00" + cn),
        None,
        default_backend(),
    ).encryptor()
    ct = enc.update(padded) + enc.finalize()
    hm = HMAC(hk, SHA256(), backend=default_backend())
    hm.update(nonce + ct)
    return base64.b64encode(b"\x02" + nonce + ct + hm.finalize()).decode()


def nip44_dec(payload, priv, pub):
    try:
        raw = base64.b64decode(payload)
        if raw[0] != 2:
            return None
        nonce, ct, mac = raw[1:33], raw[33:-32], raw[-32:]
        ck = _nip44_conv_key(priv, pub)
        keys = HKDFExpand(SHA256(), 76, nonce, default_backend()).derive(ck)
        ck2, cn, hk = keys[:32], keys[32:44], keys[44:]
        hm = HMAC(hk, SHA256(), backend=default_backend())
        hm.update(nonce + ct)
        if not secrets.compare_digest(mac, hm.finalize()):
            return None
        dec = Cipher(
            algorithms.ChaCha20(ck2, b"\x00\x00\x00\x00" + cn),
            None,
            default_backend(),
        ).decryptor()
        padded = dec.update(ct) + dec.finalize()
        l = struct.unpack(">H", padded[:2])[0]
        return padded[2 : 2 + l].decode()
    except Exception:
        return None


# ── NIP-17 Gift Wrap ───────────────────────────────────────────────────────────
def _ev_id(ev):
    s = json.dumps(
        [0, ev["pubkey"], ev["created_at"], ev["kind"], ev["tags"], ev["content"]],
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(s.encode()).hexdigest()


def _rand_ts():
    return int(time.time()) - __import__("random").randint(0, 172800)


def nip17_wrap(text, sender_priv, sender_pub, recipient_pub):
    rumor = {
        "pubkey": sender_pub,
        "created_at": int(time.time()),
        "kind": 14,
        "tags": [["p", recipient_pub]],
        "content": text,
    }
    rumor["id"] = _ev_id(rumor)
    seal = {
        "pubkey": sender_pub,
        "created_at": _rand_ts(),
        "kind": 13,
        "tags": [],
        "content": nip44_enc(json.dumps(rumor), sender_priv, recipient_pub),
    }
    seal["id"] = _ev_id(seal)
    seal["sig"] = schnorr(seal["id"], sender_priv)
    eph_priv, eph_pub = gen_keys()
    wrap = {
        "pubkey": eph_pub,
        "created_at": _rand_ts(),
        "kind": 1059,
        "tags": [["p", recipient_pub]],
        "content": nip44_enc(json.dumps(seal), eph_priv, recipient_pub),
    }
    wrap["id"] = _ev_id(wrap)
    wrap["sig"] = schnorr(wrap["id"], eph_priv)
    return wrap


def nip17_unwrap(wrap_ev, my_priv):
    seal_json = nip44_dec(wrap_ev["content"], my_priv, wrap_ev["pubkey"])
    if not seal_json:
        return None
    seal = json.loads(seal_json)
    if seal.get("kind") != 13:
        return None
    rumor_json = nip44_dec(seal["content"], my_priv, seal["pubkey"])
    if not rumor_json:
        return None
    rumor = json.loads(rumor_json)
    if rumor.get("kind") != 14:
        return None
    return rumor, seal["pubkey"]


def mkevent(kind, content, priv, pub, tags=None):
    ev = {
        "pubkey": pub,
        "created_at": int(time.time()),
        "kind": kind,
        "tags": tags or [],
        "content": content,
    }
    ev["id"] = _ev_id(ev)
    ev["sig"] = schnorr(ev["id"], priv)
    return ev


# ── SignalingPool ──────────────────────────────────────────────────────────────
class SignalingPool:
    def __init__(self, priv, pub, peer_pub):
        self._priv = priv
        self._pub = pub
        self._peer_pub = peer_pub
        self._conns = {}
        self._seen = {}
        self._tasks = []
        self._sess = None
        self._connected = False
        self._peer_pending = asyncio.Queue()
        self._lock = asyncio.Lock()

    @property
    def connected(self):
        return len(self._conns)

    async def start(self):
        self._sess = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=60, connect=15, sock_read=60),
            connector=aiohttp.TCPConnector(ssl=SSL_CTX) if PROXY else None,
        )
        for url in RELAYS:
            self._tasks.append(asyncio.create_task(self._connect(url)))
        # Wait for at least one relay to connect
        while not self._connected:
            await asyncio.sleep(0.5)
        # Let subscriptions settle
        await asyncio.sleep(1)
        await self._subscribe_peer_dms()

    async def close(self):
        for t in self._tasks:
            t.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        for ws in list(self._conns.values()):
            try:
                await ws.close()
            except Exception:
                pass
        self._conns.clear()
        if self._sess and not self._sess.closed:
            await self._sess.close()
            await asyncio.sleep(0.25)

    async def send_peer_info(self, ip: str, port: int):
        """Send hole punch info to peer via NIP-17 DM."""
        content = json.dumps({"ip": ip, "port": port, "role": "hole_punch"})
        ev = nip17_wrap(content, self._priv, self._pub, self._peer_pub)
        msg = json.dumps(["EVENT", ev])
        for ws in list(self._conns.values()):
            try:
                await ws.send_str(msg)
            except Exception:
                pass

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
            msg = json.dumps([
                "REQ",
                sid,
                {
                    "kinds": [1059],
                    "#p": [self._pub],
                    "since": int(time.time()) - 60,
                    "limit": 0,
                },
            ])
            for ws in list(self._conns.values()):
                try:
                    await ws.send_str(msg)
                except Exception:
                    pass

    async def _connect(self, url):
        bo = 2
        kw = {"headers": {"User-Agent": "P2PDesktop/1.0"}}
        if PROXY:
            kw["proxy"] = PROXY
        while True:
            try:
                async with self._sess.ws_connect(url, ssl=SSL_CTX, **kw) as ws:
                    self._conns[url] = ws
                    bo = 2
                    self._connected = True
                    ping_task = asyncio.create_task(self._ping(ws))
                    async for msg in ws:
                        if msg.type == aiohttp.WSMsgType.TEXT:
                            await self._handle(msg.data)
                        elif msg.type in (
                            aiohttp.WSMsgType.ERROR,
                            aiohttp.WSMsgType.CLOSED,
                        ):
                            break
                    ping_task.cancel()
                    try:
                        await ping_task
                    except Exception:
                        pass
            except asyncio.CancelledError:
                return
            except Exception:
                pass
            finally:
                self._conns.pop(url, None)
                self._connected = bool(self._conns)
            await asyncio.sleep(bo)
            bo = min(bo * 2, 60)

    async def _ping(self, ws):
        while True:
            await asyncio.sleep(30)
            try:
                await asyncio.wait_for(ws.ping(), timeout=10)
            except Exception:
                break

    async def _handle(self, raw):
        try:
            msg = json.loads(raw)
        except Exception:
            return
        if not isinstance(msg, list) or not msg:
            return
        if msg[0] == "EVENT" and len(msg) >= 3:
            ev = msg[2]
            if ev.get("kind") == 1059:
                eid = ev.get("id", "")
                if eid in self._seen:
                    return
                self._seen[eid] = time.time()
                rumor_data = nip17_unwrap(ev, self._priv)
                if rumor_data is None:
                    return
                rumor, sender = rumor_data
                sender_hex = sender if isinstance(sender, str) else sender
                if sender_hex == self._peer_pub:
                    try:
                        info = json.loads(rumor.get("content", ""))
                        if info.get("role") == "hole_punch":
                            ip = info.get("ip")
                            port = info.get("port")
                            if ip and port:
                                await self._peer_pending.put((ip, int(port)))
                    except Exception:
                        pass


# ── Public API ────────────────────────────────────────────────────────────────
async def signaling_exchange(
    my_priv: str, my_pub: str, peer_pub: str, my_ip: str, my_port: int
):
    """
    Host-side: start signaling pool, send my info, wait for peer's info.
    Returns (peer_ip, peer_port).
    """
    pool = SignalingPool(my_priv, my_pub, peer_pub)
    await pool.start()
    asyncio.create_task(pool.send_peer_info(my_ip, my_port))
    peer_ip, peer_port = await pool.wait_for_peer_info(timeout=30)
    await pool.close()
    return peer_ip, peer_port


async def signaling_connect(
    my_priv: str, my_pub: str, peer_pub: str, my_ip: str, my_port: int
):
    """
    Client-side: start signaling pool, send my info, wait for peer's info.
    Returns (peer_ip, peer_port).
    """
    pool = SignalingPool(my_priv, my_pub, peer_pub)
    await pool.start()
    asyncio.create_task(pool.send_peer_info(my_ip, my_port))
    peer_ip, peer_port = await pool.wait_for_peer_info(timeout=30)
    await pool.close()
    return peer_ip, peer_port
