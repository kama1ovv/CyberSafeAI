"""Shared desktop header format, independent of the database and UI."""
import re

DEVICE_HEADER = "X-CyberSafe-Device"
DEVICE_SECRET_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)
