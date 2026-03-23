"""Cross-platform screen capture using mss."""
import io
from typing import Tuple

import mss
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
    """Capture full screen, return JPEG bytes. Falls back to a placeholder in headless environments."""
    try:
        sct = _get_sct()
        monitor = sct.monitors[0]
        screenshot = sct.grab(monitor)
        img = Image.frombytes("RGB", screenshot.size, screenshot.bgra, "raw", "BGRX")
        img = img.convert("RGB")
    except Exception:
        # Headless or no display: return a placeholder image
        w, h = get_screen_size()
        img = Image.new("RGB", (w, h), color=(30, 30, 30))
    buf = io.BytesIO()
    img.save(buf, "JPEG", quality=quality)
    return buf.getvalue()
