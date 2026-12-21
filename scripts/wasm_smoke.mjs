// Checks the WebAssembly build (web/pkg) against the native `nth --greppable`:
//   node scripts/wasm_smoke.mjs target/release/nth
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { initSync, identify, version } from "../web/pkg/name_that_hash.js";

initSync({ module: readFileSync(new URL("../web/pkg/name_that_hash_bg.wasm", import.meta.url)) });
const nth = process.argv[2];
// nth --greppable prints [link=..] markup as its text, as rich did
const unlink = (s) => s.replace(/\[link[^\]]*\]|\[\/link\]/g, "");
const cases = [
  ["5f4dcc3b5aa765d61d8327deb882cf99", []],
  ["da39a3ee5e6b4b0d3255bfef95601890afd80709", []],
  ["b109f3bbbc244eb82441917ed06d618b9008dd09b3befd1b5e07394c706a8bb980b1d7785e5976ec049b46df5f1326af5a2ea6d103fd07c95385ffab0cacbc86", []],
  ["####5d41402abc4b2a76b9719d911017c592###", ["-e"]],
  ["NWY0ZGNjM2I1YWE3NjVkNjFkODMyN2RlYjg4MmNmOTk=", ["-b64"]],
  ["abc", []],
];
let failed = 0;
for (const [hash, flags] of cases) {
  const native = execFileSync(nth, ["-g", "-t", hash, ...flags], { encoding: "utf8" });
  const wasm = identify(hash, flags.includes("-e"), flags.includes("-b64"), false);
  const same = JSON.stringify(JSON.parse(unlink(native))) === JSON.stringify(JSON.parse(unlink(wasm)));
  if (!same) failed++;
  console.log(`${same ? "ok  " : "FAIL"} ${hash} ${flags.join(" ")}`);
}
console.log(`wasm ${version()}: ${cases.length - failed}/${cases.length} match nth`);
// The web page's Summary column shows `description` from this output.
const md5 = JSON.parse(identify("5f4dcc3b5aa765d61d8327deb882cf99", false, false, false))[
  "5f4dcc3b5aa765d61d8327deb882cf99"
].find((t) => t.name === "MD5");
const described = md5 && md5.description === "General-purpose checksum, also used for unsalted password storage";
if (!described) failed++;
console.log(`${described ? "ok  " : "FAIL"} wasm output carries the MD5 description`);
process.exit(failed ? 1 : 0);
