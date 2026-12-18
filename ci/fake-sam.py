#!/usr/bin/env python3

import base64
import hashlib
import socket
import socketserver
import struct
import sys
import threading
import time

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 7656
INFO_HASH = bytes.fromhex(sys.argv[2]) if len(sys.argv) > 2 else b"\x5a" * 20
ANNOUNCE_DUMP = sys.argv[3] if len(sys.argv) > 3 else None

PEER_LINGER = 8.0
FORWARD_DELAY = 1.5


def i2p_b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode().replace("+", "-").replace("/", "~")


def key_blob(fill: int) -> bytes:
    private = bytes((fill * 7 + i * 73 + 41) & 0xFF for i in range(288))
    return bytes([fill]) * 384 + b"\x05\x00\x04" + b"\x00\x07\x00\x00" + private


def destination_of(blob: bytes) -> bytes:
    return blob[:391]


def b32_of(dest: bytes) -> str:
    return base64.b32encode(hashlib.sha256(dest).digest()).decode().lower().rstrip("=")


OUR_BLOB = key_blob(0x42)


def private_marker(blob: bytes) -> str:
    return i2p_b64(blob)[524:572]

TRACKER_DEST = destination_of(key_blob(0x11))
PEER_DEST = destination_of(key_blob(0x33))

TRACKER_B32 = b32_of(TRACKER_DEST)
PEER_B32 = b32_of(PEER_DEST)

log_lock = threading.Lock()


def log(*a):
    with log_lock:
        print("fake-sam:", *a, file=sys.stderr, flush=True)


def readline(f) -> str:
    line = f.readline()
    return line.decode("utf-8", "replace").strip() if line else ""


def announce_response() -> bytes:
    peers = hashlib.sha256(PEER_DEST).digest()
    body = b"d8:intervali1800e5:peers" + str(len(peers)).encode() + b":" + peers + b"e"
    return (
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
        + str(len(body)).encode()
        + b"\r\nConnection: close\r\n\r\n"
        + body
    )


def play_peer(sock: socket.socket):
    try:
        sock.sendall(
            b"\x13BitTorrent protocol" + b"\x00" * 8 + INFO_HASH + b"-XX0000-fakefakefake"
        )
        sock.settimeout(10)
        sock.recv(68)
        sock.sendall(struct.pack(">IB", 1, 15))
        time.sleep(PEER_LINGER)
    except OSError:
        pass
    finally:
        sock.close()


def dial_forward(port: int):
    time.sleep(FORWARD_DELAY)
    try:
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    except OSError as e:
        log("could not reach forward port", port, e)
        return
    log("dialled the forward port", port)
    try:
        sock.sendall(i2p_b64(key_blob(0x33)).encode() + b" FROM_PORT=0 TO_PORT=0\n")
        play_peer(sock)
    except OSError:
        sock.close()


def hold_open(sock: socket.socket):
    try:
        sock.settimeout(None)
        while sock.recv(4096):
            pass
    except OSError:
        pass


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        stream = sock.makefile("rb")

        if not readline(stream).startswith("HELLO"):
            log("connection did not open with HELLO")
            return
        sock.sendall(b"HELLO REPLY RESULT=OK VERSION=3.3\n")

        command = readline(stream)
        log("command:", command[:90])

        if command.startswith("SESSION CREATE"):
            offered = next(
                (f[12:] for f in command.split() if f.startswith("DESTINATION=")), ""
            )
            log("session reuses the saved key:", offered == i2p_b64(OUR_BLOB))
            sock.sendall(
                b"SESSION STATUS RESULT=OK DESTINATION="
                + i2p_b64(OUR_BLOB).encode()
                + b"\n"
            )
            hold_open(sock)
        elif command.startswith("STREAM FORWARD"):
            port = next(
                (int(f[5:]) for f in command.split() if f.startswith("PORT=")), None
            )
            sock.sendall(b"STREAM STATUS RESULT=OK\n")
            if port:
                threading.Thread(target=dial_forward, args=(port,), daemon=True).start()
            hold_open(sock)
        elif command.startswith("STREAM CONNECT"):
            dest = next(
                (f[12:] for f in command.split() if f.startswith("DESTINATION=")), ""
            )
            sock.sendall(b"STREAM STATUS RESULT=OK\n")
            if dest.startswith(TRACKER_B32):
                log("serving a tracker announce")
                try:
                    sock.settimeout(20)
                    request = sock.recv(8192)
                    if ANNOUNCE_DUMP:
                        with open(ANNOUNCE_DUMP, "ab") as dump:
                            dump.write(request)
                    sock.sendall(announce_response())
                except OSError:
                    pass
                sock.close()
            else:
                log("serving a peer")
                play_peer(sock)
        elif command.startswith("NAMING LOOKUP"):
            name = command.split("NAME=", 1)[1].strip() if "NAME=" in command else ""
            sock.sendall(
                b"NAMING REPLY RESULT=OK NAME="
                + name.encode()
                + b" VALUE="
                + i2p_b64(TRACKER_DEST).encode()
                + b"\n"
            )
            sock.close()
        else:
            log("unhandled command:", command[:80])


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    log(f"listening on 127.0.0.1:{PORT}")
    log("tracker b32:", TRACKER_B32)
    log("peer b32:", PEER_B32)
    log("private marker:", private_marker(OUR_BLOB))
    Server(("127.0.0.1", PORT), Handler).serve_forever()
