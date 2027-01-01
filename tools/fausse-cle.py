#!/usr/bin/env python3
"""Clé FIDO2 simulée par /dev/uhid, pour les essais : usage fausse-cle.py GRAINE [PIN]   (TOUCH=secondes avant le toucher)

Gère ce qu'utilise Sibylle : getInfo, clientPIN (protocole 1), makeCredential et
getAssertion avec hmac-secret. Comme une vraie clé, la valeur diffère avec et sans PIN.
Aucune sécurité : ne jamais s'en servir comme clé réelle."""
import glob, hashlib, hmac, os, select, struct, sys, time
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from fido2 import cbor

SEED = hashlib.sha256(sys.argv[1].encode()).digest()
PIN = sys.argv[2] if len(sys.argv) > 2 else None
NAME = b"Fausse cle Sibylle " + sys.argv[1].encode()
DESC = bytes.fromhex("06d0f10901a1010920150026ff007508954081020921150026ff00750895409102c0")
sha = lambda b: hashlib.sha256(b).digest()
mac = lambda k, b: hmac.new(k, b, hashlib.sha256).digest()
say = lambda *a: print(*a, file=sys.stderr, flush=True)

agree = ec.generate_private_key(ec.SECP256R1())
token = os.urandom(32)
fd = os.open("/dev/uhid", os.O_RDWR)
os.write(fd, struct.pack("<I128s64s64sHHIIII4096s", 11, NAME, b"", b"", len(DESC), 3, 0x1209, 0xF1D0, 0, 0, DESC))


def cose(key):
    n = key.public_key().public_numbers()
    return {1: 2, 3: -25, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")}


def shared(peer):
    n = ec.EllipticCurvePublicNumbers(int.from_bytes(peer[-2], "big"), int.from_bytes(peer[-3], "big"), ec.SECP256R1())
    return sha(agree.exchange(ec.ECDH(), n.public_key()))


def aes(key, data, decrypt=False):
    c = Cipher(algorithms.AES(key), modes.CBC(bytes(16)))
    c = c.decryptor() if decrypt else c.encryptor()
    return c.update(data) + c.finalize()


def make_id(rp):
    nonce = os.urandom(16)
    return nonce + mac(SEED, nonce + sha(rp.encode()))


def ours(rp, i):
    return len(i) == 48 and hmac.compare_digest(i[16:], mac(SEED, i[:16] + sha(rp.encode())))


def signer(i):
    return ec.derive_private_key(int.from_bytes(mac(SEED, b"sig" + i), "big") >> 1, ec.SECP256R1())


class Cancelled(Exception):
    pass


def touch():
    say("toucher")
    end = time.time() + float(os.environ.get("TOUCH", 0.7))
    while (left := end - time.time()) > 0:
        if select.select([fd], [], [], left)[0]:
            event = os.read(fd, 4380)
            if event[:4] == b"\x06\0\0\0" and b"\x91\0\0" in event[4:16]:
                say("annulé")
                raise Cancelled


def ctap(cmd, m):
    if cmd == 4:
        return {1: ["FIDO_2_0"], 2: ["hmac-secret"], 3: bytes(16),
                4: {"rk": True, "up": True, "plat": False, "clientPin": PIN is not None}, 5: 1200, 6: [1]}
    if cmd == 6:
        if m[2] == 1:
            return {3: 8}
        if m[2] == 2:
            return {1: cose(agree)}
        if m[2] == 5:
            k = shared(m[3])
            if aes(k, m[6], True) != sha(PIN.encode())[:16]:
                return 0x31
            return {2: aes(k, token)}
        return 0x3E
    if cmd == 1:
        uv = 8 in m
        if PIN and not uv:
            return 0x36
        if uv and m[8] != mac(token, m[1])[:16]:
            return 0x33
        touch()
        i = make_id(m[2]["id"])
        n = signer(i).public_key().public_numbers()
        pub = cbor.encode({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})
        data = sha(m[2]["id"].encode()) + bytes([0xC1 | (4 if uv else 0)]) + bytes(4) + bytes(16)
        data += struct.pack(">H", len(i)) + i + pub + cbor.encode({"hmac-secret": True})
        sig = signer(i).sign(data + m[1], ec.ECDSA(hashes.SHA256()))
        say("jeton créé, résident :", m.get(7, {}).get("rk", False))
        return {1: "packed", 2: data, 3: {"alg": -7, "sig": sig}}
    if cmd == 2:
        i = next((c["id"] for c in m.get(3, []) if ours(m[1], c["id"])), None)
        up = m.get(5, {}).get("up", True)
        if up:
            touch()
        if i is None:
            return 0x2E
        uv, ext = 6 in m, b""
        if "hmac-secret" in m.get(4, {}):
            e = m[4]["hmac-secret"]
            k = shared(e[1])
            assert e[3] == mac(k, e[2])[:16]
            ext = cbor.encode({"hmac-secret": aes(k, mac(mac(SEED, i + bytes([uv])), aes(k, e[2], True)))})
        data = sha(m[1].encode()) + bytes([int(up) | (4 if uv else 0) | (0x80 if ext else 0)]) + bytes(4) + ext
        return {1: {"id": i, "type": "public-key"}, 2: data, 3: signer(i).sign(data + m[2], ec.ECDSA(hashes.SHA256()))}
    return 0x01


def send(cid, cmd, data):
    parts, rest, seq = [cid + bytes([0x80 | cmd]) + struct.pack(">H", len(data)) + data[:57]], data[57:], 0
    while rest:
        parts.append(cid + bytes([seq]) + rest[:59])
        rest, seq = rest[59:], seq + 1
    for p in parts:
        os.write(fd, struct.pack("<IH4096s", 12, 64, p.ljust(64, b"\0")))


def node():
    """udev n'existe pas dans le conteneur : créer le /dev/hidrawN correspondant."""
    for _ in range(40):
        for path in glob.glob("/sys/class/hidraw/*"):
            if NAME.decode() in open(path + "/device/uevent").read():
                dev, (a, b) = "/dev/" + os.path.basename(path), open(path + "/dev").read().split(":")
                if not os.path.exists(dev):
                    os.mknod(dev, 0o20600, os.makedev(int(a), int(b)))
                return say("prête :", dev)
        time.sleep(0.05)


pending, ready = {}, False
while True:
    event = os.read(fd, 4380)
    kind = struct.unpack("<I", event[:4])[0]
    if kind == 2 and not ready:  # START
        ready = True
        node()
    if kind != 6:  # OUTPUT
        continue
    frame = event[4:4 + struct.unpack("<H", event[4100:4102])[0]]
    frame = frame[-64:] if len(frame) >= 64 else frame
    cid, first = frame[:4], frame[4]
    if first & 0x80:
        pending[cid] = [first & 0x7F, struct.unpack(">H", frame[5:7])[0], frame[7:]]
    elif cid in pending:
        pending[cid][2] += frame[5:]
    else:
        continue
    cmd, size, data = pending[cid]
    if len(data) < size:
        continue
    data = data[:size]
    del pending[cid]
    if cmd == 6:  # INIT
        send(cid, 6, data[:8] + os.urandom(4) + bytes([2, 1, 0, 0, 4 | 8]))
    elif cmd == 0x10:
        try:
            out = ctap(data[0], cbor.decode(data[1:]) if len(data) > 1 else {})
        except Cancelled:
            out = 0x2D
        send(cid, 0x10, bytes([out]) if isinstance(out, int) else b"\0" + cbor.encode(out))
