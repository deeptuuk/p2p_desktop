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
    """Async wrapper: query STUN, return (ip, port)."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(None, get_public_addr_sync)


def get_public_addr_sync() -> tuple:
    """Synchronous STUN query."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(5)
    try:
        return stun_binding_request(sock, STUN_SERVER)
    finally:
        sock.close()
