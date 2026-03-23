#!/usr/bin/env python3
"""P2P Desktop Control — Entry point."""
import asyncio
import json
import os
import sys

from nostr_signaling import derive_pub, to_npub, to_nsec, nsec2hex, gen_keys, npub2hex
from host import run_host
from client import run_client

KEY_FILE = ".nostr_key"


def load_or_gen_key(nsec_arg: str = None):
    if nsec_arg:
        try:
            priv = nsec2hex(nsec_arg) if nsec_arg.startswith("nsec1") else nsec_arg
            if len(priv) != 64:
                raise ValueError("bad format")
            pub = derive_pub(priv)
            return priv, pub
        except Exception as e:
            print(f"Key parse failed ({e}), using local key")
    if os.path.exists(KEY_FILE):
        try:
            with open(KEY_FILE) as f:
                d = json.load(f)
            priv = nsec2hex(d["nsec"])
            pub = derive_pub(priv)
            print(f"Key loaded: {to_npub(pub)[:30]}...")
            return priv, pub
        except Exception:
            pass
    priv, pub = gen_keys()
    with open(KEY_FILE, "w") as f:
        json.dump({"nsec": to_nsec(priv), "npub": to_npub(pub)}, f)
    print(f"New keypair saved to {KEY_FILE}")
    print(f"  npub: {to_npub(pub)}")
    print(f"  nsec: {to_nsec(priv)}  <- backup!")
    return priv, pub


USAGE = """P2P Desktop Control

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
            peer_pub = npub2hex(host_npub)
        except Exception as e:
            print(f"Invalid host npub: {e}")
            sys.exit(1)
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
