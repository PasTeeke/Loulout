import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

// Le module importe Prisma : on ne garde que sa fonction pure.
const code = readFileSync(new URL("../backend/src/cti/ioc-alerts.js", import.meta.url), "utf8").replace(/^import .*$/gm, "");
const { containsIoc } = await import(`data:text/javascript,${encodeURIComponent(code)}`);

const cases = [
  ["ip", "10.0.0.1", ["src=10.0.0.1 dst", "vu 10.0.0.1.", "10.0.0.1:443", "ip-10.0.0.1-x", '{"m":"a\\n10.0.0.1"}'], ["10.0.0.12", "110.0.0.1", "1.10.0.0.1", "10.0.0.1.5", ""]],
  ["ip", "2001:db8::1", ["src:2001:db8::1 ok", "[2001:DB8::1]:443", "de 2001:db8::1: refusé"], ["2001:db8::12", "2001:db8::1:5:6", "fe80:2001:db8::1"]],
  ["domain", "exemple.fr", ["vers exemple.fr.", "mail.exemple.fr", "a@exemple.fr", "https://EXEMPLE.fr/a", '"m\\nexemple.fr"'], ["notexemple.fr", "mon-exemple.fr", "exemple.fr.pirate.com", "exemple.france", "éexemple.fr"]],
  ["url", "http://a.fr/x", ["GET http://a.fr/x", "http://a.fr/x?b=1", "http://a.fr/x/y"], ["http://a.fr/xyz", "http://a.fr/x.php"]],
  ["url", "http://a.fr/", ["http://a.fr/charge.exe"], ["http://b.fr/"]],
  ["md5", "a".repeat(32), [`MD5=${"A".repeat(32)},`], ["a".repeat(40)]],
];
for (const [type, value, yes, no] of cases) test(`${type} ${value.slice(0, 20)} : reconnu entier, jamais dans un autre`, () => {
  for (const t of yes) assert.equal(containsIoc(t, { type, value }), true, t);
  for (const t of no) assert.equal(containsIoc(t, { type, value }), false, t);
});
