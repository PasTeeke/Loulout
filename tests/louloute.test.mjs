import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

// Les deux modules importent Prisma : on ne garde que leurs fonctions pures.
const pure = async (path, names) => {
  const code = readFileSync(new URL(`../backend/src/cti/${path}`, import.meta.url), "utf8")
    .replace(/^import .*$/gm, "").replace(/^export const ATTACK.*$/m, "const ATTACK = { tactics: [], techniques: [] };");
  return import(`data:text/javascript,${encodeURIComponent(code)}#${names}`);
};

test("mon parc : une ligne par logiciel, sans doublon, et rien si la liste est vide", async () => {
  const { parsePark, cveInPark } = await pure("park.js");
  assert.deepEqual(parsePark("FortiOS\n\n FortiOS ;Exchange Server, x"), ["FortiOS", "Exchange Server"]);
  assert.deepEqual(cveInPark([]), { id: "" });
  assert.equal(cveInPark(["Exchange Server"]).OR[1].cpes.contains, "Exchange_Server");
});

test("couverture ATT&CK : les sous-techniques comptent pour leur technique mère", async () => {
  const { countCoverage } = await pure("attack.js");
  const c = countCoverage([{ campaignId: "a", ttpId: "T1566.001" }, { campaignId: "a", ttpId: "T1566.002" }], [{ id: "h", mitreTtps: "t1566, T1059.001" }]);
  assert.deepEqual(c, { T1566: { campaigns: 1, hunts: 1 }, T1059: { campaigns: 0, hunts: 1 } });
});

test("alerte de Quintus : un faux positif le reste, une alerte résolue revient si un scan plus récent la voit", async () => {
  const { alertAction } = await pure("../services/quintus.js");
  const updatedAt = new Date("2026-01-02"), before = "2026-01-01", after = "2026-01-03";
  assert.equal(alertAction(undefined, after), "create");
  assert.equal(alertAction({ status: "résolue", updatedAt }, before), null);
  assert.equal(alertAction({ status: "résolue", updatedAt }, after), "reopen");
  assert.equal(alertAction({ status: "faux positif", updatedAt }, after), null);
  assert.equal(alertAction({ status: "en cours", updatedAt }, after), null);
});
