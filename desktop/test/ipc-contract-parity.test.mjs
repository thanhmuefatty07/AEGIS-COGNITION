import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

function collectSourceFiles(dir) {
  const files = [];
  for (const entry of readdirSync(dir)) {
    const fullPath = join(dir, entry);
    if (statSync(fullPath).isDirectory()) {
      files.push(...collectSourceFiles(fullPath));
    } else if (/\.(ts|tsx)$/.test(entry)) {
      files.push(fullPath);
    }
  }
  return files;
}

test("every frontend desktopRequest command is authorized or host-mediated in Tauri main.rs (P0-01)", () => {
  const srcRoot = fileURLToPath(new URL("../src", import.meta.url));
  const protocolPath = fileURLToPath(new URL("../src/protocol.ts", import.meta.url));
  const tauriMainPath = fileURLToPath(new URL("../src-tauri/src/main.rs", import.meta.url));

  const protocolSource = readFileSync(protocolPath, "utf8");
  const tauriMainSource = readFileSync(tauriMainPath, "utf8");

  const authMatch = tauriMainSource.match(
    /(?:pub(?:\(crate\))?\s+)?fn\s+authorize_workspace_request\([\s\S]*?\r?\n\}/,
  );
  assert.notEqual(authMatch, null, "desktop/src-tauri/src/main.rs must define authorize_workspace_request()");
  const authBody = authMatch[0];
  const authorizedCommands = new Set(
    [...authBody.matchAll(/"([a-z0-9_.]+)"/g)].map((m) => m[1]),
  );

  for (const fnName of [
    "host_confirm_extension_action",
    "host_open_external_path",
    "desktop_request",
  ]) {
    assert.equal(
      protocolSource.includes(`invoke<string>("${fnName}", { frame })`) ||
        protocolSource.includes(`invoke("${fnName}", { frame })`),
      true,
      `protocol.ts must statically invoke ${fnName}`,
    );
  }

  const hostMediatedInvokes = new Map();
  const routedPairs = [
    ["extensions.set_state", "host_confirm_extension_action"],
    ["extensions.add_mcp_metadata", "host_confirm_extension_action"],
    ["extensions.test_mcp", "host_confirm_extension_action"],
    ["extensions.activate_mcp", "host_confirm_extension_action"],
    ["extensions.mcp_skill_set_state", "host_confirm_extension_action"],
    ["workspace.open_external", "host_open_external_path"],
  ];
  for (const [cmd, handler] of routedPairs) {
    assert.equal(
      protocolSource.includes(`"${cmd}"`) && protocolSource.includes(`"${handler}"`),
      true,
      `protocol.ts must route host-mediated command ${cmd} through ${handler}`,
    );
    assert.equal(
      tauriMainSource.includes(`fn ${handler}(`) && tauriMainSource.includes(handler),
      true,
      `main.rs must define and register #[tauri::command] ${handler} for ${cmd}`,
    );
    hostMediatedInvokes.set(cmd, handler);
  }

  const emittedCommands = new Set();
  for (const file of collectSourceFiles(srcRoot)) {
    const text = readFileSync(file, "utf8");
    for (const match of text.matchAll(/desktopRequest\s*(?:<[^>]+>)?\(\s*["']([a-z0-9_.]+)["']/g)) {
      emittedCommands.add(match[1]);
    }
  }

  assert.equal(emittedCommands.size > 0, true, "Expected desktopRequest commands in desktop/src/");
  const uncovered = [...emittedCommands].filter(
    (cmd) => !authorizedCommands.has(cmd) && !hostMediatedInvokes.has(cmd),
  );
  assert.deepEqual(
    uncovered,
    [],
    `Found desktopRequest commands neither allowlisted in authorize_workspace_request() nor host-mediated via protocol.ts -> main.rs: ${uncovered.join(", ")}`,
  );
});
