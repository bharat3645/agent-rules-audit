import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const action = readFileSync(join(root, "action.yml"), "utf8");
const readme = readFileSync(join(root, "README.md"), "utf8");

// Top-level keys under "inputs:" (two-space indent), without a YAML parser:
// the package has zero dependencies and stays that way.
function actionInputs(src) {
  const block = src.split(/^inputs:\s*$/m)[1].split(/^\S/m)[0];
  return [...block.matchAll(/^  ([a-z][a-z-]*):\s*$/gm)].map((m) => m[1]);
}

test("action.yml runs the CLI that ships in this repo", () => {
  assert.match(action, /using: composite/);
  assert.match(action, /github\.action_path \}\}\/bin\/cli\.js/);
  assert.ok(existsSync(join(root, "bin", "cli.js")));
});

test("every action input is documented in the README's action section", () => {
  const inputs = actionInputs(action);
  assert.deepEqual(inputs, ["paths", "strict", "sarif-file", "baseline", "fail", "working-directory"]);
  const section = readme.split("## Use in GitHub Actions")[1]?.split(/^## /m)[0];
  assert.ok(section, "README needs a '## Use in GitHub Actions' section");
  for (const name of inputs) {
    assert.ok(section.includes(`\`${name}\``), `README action section does not document input '${name}'`);
  }
});

test("action exit-code contract matches the CLI header", () => {
  const cli = readFileSync(join(root, "bin", "cli.js"), "utf8");
  for (const [code, meaning] of [["0", "A or B"], ["2", "C or D"], ["3", "F"], ["4", "usage"]]) {
    assert.match(cli, new RegExp(`\\*\\s+${code}\\s+.*${meaning}`));
  }
  assert.match(action, /0 A\/B, 2 C\/D, 3 F, 1 any finding under strict, 4 usage error/);
});
