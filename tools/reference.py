# Recalcule la valeur du test golden_vector sans le code Rust (paquet argon2-cffi).
import hashlib,hmac,struct
from argon2.low_level import hash_secret_raw,Type
enc=lambda *f:b"".join(struct.pack(">I",len(x))+x for x in f)
salt=hashlib.sha256(enc(b"sibylle/v1/site",b"example.org",b"alice",struct.pack(">I",1))).digest()
k=hash_secret_raw(b"correct horse",salt,3,65536,4,32,Type.ID)
al=(b"abcdefghijklmnopqrstuvwxyz"+b"abcdefghijklmnopqrstuvwxyz".upper()+b"0123456789"+b"!#$%&*+-=?@_")
info=enc(b"sibylle/v1/password",struct.pack(">I",20),al)
def st():
    c=0
    while 1:
        yield from hmac.new(k,info+struct.pack(">I",c)+b"\x01",hashlib.sha256).digest(); c+=1
s=st(); lim=256-256%len(al)
def ch():
    while 1:
        b=next(s)
        if b<lim: return al[b%len(al)]
while 1:
    o=bytes(ch() for _ in range(20)).decode()
    if any(c.islower() for c in o) and any(c.isupper() for c in o) and any(c.isdigit() for c in o) and any(not c.isalnum() for c in o): break
print(o)

# Même calcul avec un secret de clé de 16 octets 0x07 (golden_vector_with_key).
from argon2.low_level import core, ffi, lib
out, pwd, slt, sec = (ffi.new("uint8_t[]", x) for x in (32, b"correct horse", salt, b"\x07" * 16))
ctx = ffi.new("argon2_context *", dict(out=out, outlen=32, pwd=pwd, pwdlen=13, salt=slt, saltlen=32, secret=sec,
    secretlen=16, ad=ffi.NULL, adlen=0, t_cost=3, m_cost=65536, lanes=4, threads=4, version=0x13,
    allocate_cbk=ffi.NULL, free_cbk=ffi.NULL, flags=lib.ARGON2_DEFAULT_FLAGS))
assert core(ctx, Type.ID.value) == 0
k = bytes(ffi.buffer(out, 32)); s = st()
while 1:
    o = bytes(ch() for _ in range(20)).decode()
    if any(c.islower() for c in o) and any(c.isupper() for c in o) and any(c.isdigit() for c in o) and any(not c.isalnum() for c in o): break
print(o)
