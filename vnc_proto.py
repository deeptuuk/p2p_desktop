"""VNC-like binary protocol over UDP.

Message format: 5-byte header [msg_type(1), length(4)] + payload.
"""
import struct

MSG_HANDSHAKE_HELLO = 0x10
MSG_HANDSHAKE_ACK    = 0x11
MSG_SCREEN_UPDATE    = 0x01
MSG_MOUSE_MOVE       = 0x02
MSG_KEY_EVENT        = 0x03


def unpack_header(header: bytes) -> tuple:
    """Parse header: returns (msg_type, length)."""
    if len(header) < 5:
        raise ValueError("Header too short")
    return struct.unpack("!BI", header[:5])


# ── Handshake ────────────────────────────────────────────────────────────────
def pack_hello(screen_w: int, screen_h: int) -> bytes:
    """Hello: 5-byte header + 4-byte payload (w:2, h:2)."""
    payload = struct.pack("!HH", screen_w, screen_h)
    return struct.pack("!BI", MSG_HANDSHAKE_HELLO, len(payload)) + payload


def unpack_hello(payload: bytes) -> tuple:
    if len(payload) < 4:
        raise ValueError("Invalid Hello")
    return struct.unpack("!HH", payload)


def pack_ack() -> bytes:
    return struct.pack("!BI", MSG_HANDSHAKE_ACK, 0)


def unpack_ack(data: bytes) -> bool:
    return len(data) >= 1 and data[0] == MSG_HANDSHAKE_ACK


# ── Screen ──────────────────────────────────────────────────────────────────
def pack_screen(jpeg_bytes: bytes) -> bytes:
    """Screen update: 5-byte header + JPEG data. Length in header."""
    return struct.pack("!BI", MSG_SCREEN_UPDATE, len(jpeg_bytes)) + jpeg_bytes


def unpack_screen(data: bytes) -> bytes:
    """Unpack screen update from full message. data = header(5) + jpeg_data."""
    if len(data) < 9:
        raise ValueError("Invalid ScreenUpdate")
    return data[5:]


# ── Mouse ───────────────────────────────────────────────────────────────────
def pack_mouse(x: int, y: int, buttons: int) -> bytes:
    """Mouse: 5-byte header + 5-byte payload (buttons:1, x:2, y:2)."""
    payload = struct.pack("!BHH", buttons, x, y)
    return struct.pack("!BI", MSG_MOUSE_MOVE, len(payload)) + payload


def unpack_mouse(data: bytes) -> tuple:
    """Unpack mouse from full message. data = header(5) + payload(5)."""
    if len(data) < 10:
        raise ValueError("Invalid MouseMove")
    buttons, x, y = struct.unpack("!BHH", data[5:10])
    return x, y, buttons


# ── Keyboard ────────────────────────────────────────────────────────────────
def pack_key(keycode: int, pressed: int) -> bytes:
    """Keyboard: 5-byte header + 5-byte payload (pressed:1, keycode:4)."""
    payload = struct.pack("!BI", pressed, keycode)
    return struct.pack("!BI", MSG_KEY_EVENT, len(payload)) + payload


def unpack_key(data: bytes) -> tuple:
    """Unpack keyboard from full message. data = header(5) + payload(5)."""
    if len(data) < 10:
        raise ValueError("Invalid KeyEvent")
    pressed, keycode = struct.unpack("!BI", data[5:10])
    return keycode, pressed
