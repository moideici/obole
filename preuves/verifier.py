"""Vérifie vecteurs/vecteurs.json sans aucun code d'Obole : bibliothèque standard
seulement, AEGIS-256 réécrit d'après la RFC 10032. Lent et non protégé : tests seulement."""
import base64, hashlib, hmac, json, pathlib, struct

# --- AES : une ronde ---
def _sbox():
    p = q = 1; s = [0] * 256
    while True:
        p = p ^ (p << 1 & 255) ^ (0x1B if p & 128 else 0)
        q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 255
        if q & 128: q ^= 9
        r = lambda n: (q << n | q >> (8 - n)) & 255
        s[p] = q ^ r(1) ^ r(2) ^ r(3) ^ r(4) ^ 99
        if p == 1: break
    s[0] = 99
    return s
S = _sbox()
x2 = lambda a: (a << 1 & 255) ^ (0x1B if a & 128 else 0)
xor = lambda *v: bytes(a ^ b for a, b in zip(*v)) if len(v) == 2 else xor(xor(*v[:-1]), v[-1])
et = lambda a, b: bytes(x & y for x, y in zip(a, b))
def ronde(e, k):
    t = [S[e[(i + 4 * (i % 4)) % 16]] for i in range(16)]
    o = []
    for c in range(0, 16, 4):
        a = t[c:c + 4]
        o += [x2(a[i]) ^ x2(a[(i + 1) % 4]) ^ a[(i + 1) % 4] ^ a[(i + 2) % 4] ^ a[(i + 3) % 4] for i in range(4)]
    return xor(bytes(o), k)

# --- AEGIS-256, étiquette de 32 octets ---
C0 = bytes.fromhex("000101020305080d1522375990e97962"); C1 = bytes.fromhex("db3d18556dc22ff12011314273b528dd")
def aegis_ouvrir(k, n, ct, tag, ad):
    k0, k1, n0, n1 = k[:16], k[16:], n[:16], n[16:]
    s = [xor(k0, n0), xor(k1, n1), C1, C0, xor(k0, C0), xor(k1, C1)]
    def maj(m):
        s[:] = [ronde(s[5], xor(s[0], m))] + [ronde(s[i - 1], s[i]) for i in range(1, 6)]
    for _ in range(4):
        for m in (k0, k1, xor(k0, n0), xor(k1, n1)): maj(m)
    for i in range(0, len(ad), 16): maj(ad[i:i + 16].ljust(16, b"\0"))
    clair = b""
    for i in range(0, len(ct), 16):
        c = ct[i:i + 16]
        p = xor(c.ljust(16, b"\0"), xor(s[1], s[4], s[5], et(s[2], s[3])))[:len(c)]
        maj(p.ljust(16, b"\0")); clair += p
    t = xor(struct.pack("<QQ", len(ad) * 8, len(ct) * 8), s[3])
    for _ in range(7): maj(t)
    assert xor(s[0], s[1], s[2]) + xor(s[3], s[4], s[5]) == tag, "étiquette"
    return clair

h = lambda k, m: hmac.new(k, m, "sha256").digest()
etendre = lambda prk, info: h(prk, info + b"\1")
b64 = lambda t: base64.urlsafe_b64decode(t + "=" * (-len(t) % 4))
be8 = lambda n: n.to_bytes(8, "big")

v = json.loads((pathlib.Path(__file__).parent.parent / "vecteurs/vecteurs.json").read_text("utf-8"))
X = bytes.fromhex
t, c, l = v["trousseau"], v["contexte"], v["lien"]
ad = hashlib.sha256(b"obole/v1/contexte" + b"".join(be8(len(x.encode())) + x.encode() for x in (c["site"], c["nom"], c["usage"]))).digest()

for j in v["jetons"]:
    epoque, maillon = j["date"] // t["periode"], X(t["maillon"])
    for e in range(t["debut"], epoque): maillon = etendre(maillon, b"obole/v1/chaine" + be8(e))
    cle = etendre(maillon, b"obole/v1/jeton" + be8(epoque))
    b = b64(j["jeton"])
    assert b[0] == epoque % 256 and b[1:33] == X(v["nonce"])
    clair = aegis_ouvrir(cle, b[1:33], b[33:-32], b[-32:], ad)
    attendu = bytes([j["lie"]]) + j["expiration"].to_bytes(5, "big") + X(v["id"]) + (X(l["cle"]) if j["lie"] else b"") + X(j["donnees"])
    assert clair == attendu
    print("jeton ", j["nom"], "ok")

for p in v["preuves"]:
    m, ci, tete = p["methode"].encode(), p["cible"].encode(), p["date"].to_bytes(5, "big") + X(v["alea_preuve"])
    mac = h(X(l["cle"]), b"obole/v1/preuve" + tete + len(m).to_bytes(4, "big") + m + len(ci).to_bytes(4, "big") + ci + hashlib.sha256(X(p["corps"])).digest())
    assert b64(p["preuve"]) == tete + mac
    print("preuve", p["methode"], p["cible"], "ok")
