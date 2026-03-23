"""Host role: capture screen, receive input commands, apply them."""
import asyncio
import socket
import struct

from stun_client import get_public_addr_sync
from hole_punch import punch_and_connect
from nostr_signaling import signaling_exchange
import vnc_proto as proto
import screen_capture
import input_inject


async def run_host(my_priv: str, my_pub: str, peer_pub: str):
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
        peer_ip, peer_port = await signaling_exchange(my_priv, my_pub, peer_pub, my_ip, my_port)
        print(f"  收到对方地址: {peer_ip}:{peer_port}")
    except Exception as e:
        print(f"Nostr 信令失败: {e}")
        raise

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
                print(f"帧发送错误: {e}")
                break
            await asyncio.sleep(frame_interval)

    async def recv_events():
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
                print(f"事件接收错误: {e}")
                break

    await asyncio.gather(send_frames(), recv_events())
