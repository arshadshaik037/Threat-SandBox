"""Keep the operator and worker keys encrypted for this Windows account."""

import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import re
import secrets
import sys


KEY_FILE = Path(__file__).resolve().with_name(".env.vm-keys")


class Blob(ctypes.Structure):
    _fields_ = [("length", ctypes.c_uint32), ("data", ctypes.c_void_p)]


def _protect(data, decrypt=False):
    buf = ctypes.create_string_buffer(data)
    source = Blob(len(data), ctypes.addressof(buf))
    target = Blob()
    crypt = ctypes.windll.crypt32
    operation = crypt.CryptUnprotectData if decrypt else crypt.CryptProtectData
    # CRYPTPROTECT_UI_FORBIDDEN, current user scope.
    if not operation(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(target)):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(target.data, target.length)
    finally:
        ctypes.windll.kernel32.LocalFree(ctypes.c_void_p(target.data))


def read_keys():
    return json.loads(_protect(KEY_FILE.read_bytes(), decrypt=True))


def setup(origin):
    if not re.fullmatch(r"https://[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+", origin):
        raise ValueError("Use the exact HTTPS service origin without a path.")
    keys = {"origin": origin, "operator": secrets.token_urlsafe(32), "worker": secrets.token_urlsafe(32)}
    encrypted = _protect(json.dumps(keys).encode())
    if json.loads(_protect(encrypted, decrypt=True)) != keys:
        raise RuntimeError("Windows key protection failed.")
    with KEY_FILE.open("xb") as out:
        out.write(encrypted)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--setup", metavar="HTTPS_ORIGIN")
    action.add_argument("--hashes", action="store_true")
    action.add_argument("--operator-key", action="store_true")
    args = parser.parse_args()
    if args.setup:
        setup(args.setup)
    keys = read_keys()
    print("Private queue " + keys["origin"] + "/vm")
    if args.operator_key:
        if not sys.stdout.isatty():
            raise SystemExit("View the operator key only in your interactive terminal.")
        print("Keep this operator key private. Enter it only on the page above.")
        print(keys["operator"])
    else:
        for role in ("operator", "worker"):
            print(f"VM_QUEUE_{role.upper()}_SHA256=" + hashlib.sha256(keys[role].encode()).hexdigest())
