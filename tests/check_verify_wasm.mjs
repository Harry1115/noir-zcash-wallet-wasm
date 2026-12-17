import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import init, { verify_message_with_bonsai as verify } from "../pkg-verify/zcash_verify.js";

const directory = new URL("../pkg-verify/", import.meta.url);
const binary = await readFile(new URL("zcash_verify_bg.wasm", directory));
const module = await WebAssembly.compile(binary);
assert.deepEqual(WebAssembly.Module.imports(module), []);
const functions = WebAssembly.Module.exports(module)
  .filter(({ kind, name }) => kind === "function" && !name.startsWith("__wbindgen_"))
  .map(({ name }) => name);
assert.deepEqual(functions, ["verify_message_with_bonsai"]);
const { memory } = await init({ module_or_path: module });
assert(memory.buffer instanceof ArrayBuffer, "verifier requires non-shared WebAssembly memory");

for (const path of process.argv.slice(2)) {
  const { network, address, message, pubkey, signature } = JSON.parse(await readFile(path, "utf8"));
  assert.equal(verify(network, address, message, pubkey, signature), true);
  assert.equal(verify(network === "main" ? "test" : "main", address, message, pubkey, signature), false);
  assert.equal(verify(network, address, `${message}!`, pubkey, signature), false);
}

for (const name of ["zcash_verify.js", "zcash_verify_bg.wasm", "zcash_verify.d.ts", "zcash_verify_bg.wasm.d.ts", "package.json"]) {
  const bytes = await readFile(new URL(name, directory));
  console.log(`${createHash("sha256").update(bytes).digest("hex")}  ${name}`);
}
