"""Client role: display host screen, capture and send input events."""
import asyncio
import io
import socket
import struct
from typing import Tuple

try:
    import tkinter as tk
    from PIL import Image, ImageTk
    HAS_TKINTER = True
except Exception:
    HAS_TKINTER = False

from stun_client import get_public_addr_sync
from hole_punch import punch_and_connect
from nostr_signaling import signaling_connect
import vnc_proto as proto


class DesktopView:
    def __init__(self, w: int, h: int):
        if not HAS_TKINTER:
            raise RuntimeError("tkinter not available")
        self.root = tk.Tk()
        self.root.title("P2P Desktop — Remote")
        self.root.geometry(f"{w}x{h}")
        self.canvas = tk.Canvas(self.root, width=w, height=h, bg="black")
        self.canvas.pack(fill="both", expand=True)
        self.img_id = self.canvas.create_image(0, 0, anchor="nw")
        self.photo = None
        self.last_x = -1
        self.last_y = -1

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


async def run_client(my_priv: str, my_pub: str, peer_pub: str):
    # 1. Get public address via STUN
    print("查询 STUN 服务器获取公网地址...")
    try:
        my_ip, my_port = get_public_addr_sync()
        print(f"  公网地址: {my_ip}:{my_port}")
    except Exception as e:
        print(f"STUN 查询失败: {e}")
        raise

    # 2. Exchange hole punch info via Nostr
    print("连接 Nostr relay 交换打洞信息...")
    try:
        peer_ip, peer_port = await signaling_connect(my_priv, my_pub, peer_pub, my_ip, my_port)
        print(f"  收到对方地址: {peer_ip}:{peer_port}")
    except Exception as e:
        print(f"Nostr 信令失败: {e}")
        raise

    # 3. UDP hole punch
    print("开始 UDP 打洞...")
    sock = await punch_and_connect(my_ip, my_port, peer_ip, peer_port)
    print("打洞成功! 直连已建立。")

    # 4. Wait for handshake hello from host
    print("等待主机握手...")
    header = b""
    while len(header) < 5:
        chunk = await asyncio.get_event_loop().sock_recv(sock, 5 - len(header))
        if not chunk:
            raise RuntimeError("Host disconnected")
        header += chunk
    msg_type, length = proto.unpack_header(header)
    if msg_type != proto.MSG_HANDSHAKE_HELLO:
        raise RuntimeError(f"Expected Hello, got {msg_type}")
    payload = b""
    while len(payload) < length:
        chunk = await asyncio.get_event_loop().sock_recv(sock, length - len(payload))
        if not chunk:
            raise RuntimeError("Host disconnected")
        payload += chunk
    sw, sh = proto.unpack_hello(header + payload)
    print(f"  收到屏幕尺寸: {sw}x{sh}")
    sock.sendall(proto.pack_ack())

    # 5. Create display window
    if not HAS_TKINTER:
        print("错误: tkinter 不可用，无法显示桌面")
        return

    view = DesktopView(sw, sh)
    loop = asyncio.get_event_loop()

    async def send_mouse_events():
        last_x, last_y = -1, -1
        while True:
            try:
                x, y = await loop.run_in_executor(None, view.get_mouse_pos)
                if x != last_x or y != last_y:
                    sock.sendall(proto.pack_mouse(x, y, 0))
                    last_x, last_y = x, y
            except Exception:
                pass
            await asyncio.sleep(0.05)

    async def recv_frames():
        while True:
            try:
                header = await loop.sock_recv(sock, 5)
                if not header:
                    break
                msg_type, length = proto.unpack_header(header)
                payload = b""
                while len(payload) < length:
                    chunk = await loop.sock_recv(sock, length - len(payload))
                    if not chunk:
                        break
                    payload += chunk
                if msg_type == proto.MSG_SCREEN_UPDATE:
                    jpg = proto.unpack_screen(header + payload)
                    await loop.run_in_executor(None, view.update_frame, jpg)
            except Exception as e:
                print(f"帧接收错误: {e}")
                break

    asyncio.create_task(send_mouse_events())
    asyncio.create_task(recv_frames())

    await loop.run_in_executor(None, view.mainloop)
