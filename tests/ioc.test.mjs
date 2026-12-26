import test from "node:test";
import assert from "node:assert/strict";
import { extractIocs, normalize } from "../backend/src/cti/ioc-utils.js";

test("un type d'IOC inconnu est refusé", () => {
  assert.equal(normalize("vu sur le poste", "le 12 mars").ok, false);
  assert.deepEqual(normalize("EVIL.exemple.net", "domain"), { ok: true, type: "domain", value: "evil.exemple.net" });
});
test("la ponctuation après une URL n'en fait pas partie", () => {
  assert.equal(extractIocs("Vu : https://evil.exemple.net/a, puis rien.")[0].value, "https://evil.exemple.net/a");
});
