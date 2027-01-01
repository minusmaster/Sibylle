"""Recalcule le code de secours depuis keys.json et la graine de fausse-cle.py, sans le code Rust."""
import hashlib, hmac, json, sys
mac = lambda k, b: hmac.new(k, b, hashlib.sha256).digest()
ring = json.load(open(sys.argv[2]))
seed, entry = hashlib.sha256(sys.argv[1].encode()).digest(), ring["keys"][0]
answer = mac(mac(seed, bytes(entry["id"]) + b"\0"), bytes(ring["salt"]))
mask = mac(mac(bytes(32), answer), b"sibylle/v1/key\x01")[:16]
secret = bytes(a ^ b for a, b in zip(mask, entry["wrapped"]))
full = secret + hashlib.sha256(b"sibylle/v1/code" + secret).digest()[:4]
bits = "".join(f"{b:08b}" for b in full)
code = "".join("0123456789ABCDEFGHJKMNPQRSTVWXYZ"[int(bits[i:i + 5], 2)] for i in range(0, 160, 5))
print("-".join(code[i:i + 4] for i in range(0, 32, 4)))
