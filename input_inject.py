"""Cross-platform input injection using pynput."""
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
        if pressed:
            m.press(btn)
        else:
            m.release(btn)


def mouse_scroll(x: int, y: int, dx: int, dy: int):
    """Scroll at current position."""
    with mouse.Controller() as m:
        m.scroll(dx, dy)


def press_key(keycode: int, pressed: bool):
    """Press/release a key. keycode = pynput KeyCode.from_vk(value)."""
    key = keyboard.KeyCode.from_vk(keycode)
    with keyboard.Controller() as k:
        if pressed:
            k.press(key)
        else:
            k.release(key)
