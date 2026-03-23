"""VNC-like binary protocol over UDP."""
import struct

MSG_HANDSHAKE_HELLO = 0x10
MSG_HANDSHAKE_ACK    = 0x11
MSG_SCREEN_UPDATE    = 0x01
MSG_MOUSE_MOVE       = 0x02
MSG_KEY_EVENT        = 0x03


def unpack_header(header: bytes) -> tuple:
    """Unpack message type and length from header. Returns (msg_type, length)."""
    if len(header) < 5:
        raise ValueError("Header too short")
    return struct.unpack("!BI", header)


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
