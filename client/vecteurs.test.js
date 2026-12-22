import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { ml_kem768_x25519 as xwing } from "@noble/post-quantum/hybrid.js";
import { deriverLien, prouver } from "./obole.js";

const v = JSON.parse(readFileSync(new URL("../vecteurs/vecteurs.json", import.meta.url)));
const hex = (t) => Uint8Array.from(Buffer.from(t, "hex"));

test("le lien et les preuves sont ceux de Rust", async () => {
  const { publicKey, secretKey } = xwing.keygen(hex(v.lien.graine_navigateur));
  assert.equal(Buffer.from(publicKey).toString("hex"), v.lien.cle_publique);
  const secret = xwing.decapsulate(hex(v.lien.chiffre), secretKey);
  const cle = await deriverLien(secret, publicKey, hex(v.lien.chiffre));
  assert.equal(cle.extractable, false);
  await assert.rejects(crypto.subtle.exportKey("raw", cle));
  for (const p of v.preuves)
    assert.equal(await prouver(cle, p.methode, p.cible, hex(p.corps), p.date, hex(v.alea_preuve)), p.preuve);
});
