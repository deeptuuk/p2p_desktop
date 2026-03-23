"""UDP hole punching. Returns a connected UDP socket or raises."""
import asyncio
import socket
import sys
import time

PUNCH_TIMEOUT = 15.0  # seconds


async def punch_and_connect(my_ip: str, my_port: int, peer_ip: str, peer_port: int) -> socket.socket:
    """
    UDP hole punch: bind to my_port, simultaneously send to peer and wait.
    Returns a connected UDP socket ready for use.
    Exits with sys.exit(1) on timeout.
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
            if addr[0] == peer_ip:
                print(f"  Hole punched! Received '{data.decode(errors='replace')}' from {addr}")
                return sock
        except socket.timeout:
            pass

        await asyncio.sleep(0.2)

    print("打洞失败: 15秒内未收到对方UDP包")
    sock.close()
    sys.exit(1)
