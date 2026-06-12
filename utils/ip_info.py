import socket
import requests


def get_local_ip() -> str:
    # Best-effort local IP detection
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    finally:
        s.close()


def get_public_ip(timeout: float = 3.0) -> str:
    # Uses ipify
    r = requests.get("https://api.ipify.org?format=json", timeout=timeout)
    r.raise_for_status()
    return r.json().get("ip", "Unavailable")

