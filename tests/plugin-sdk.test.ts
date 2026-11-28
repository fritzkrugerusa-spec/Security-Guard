import { describe, expect, it } from "vitest";
import { pluginApiVersion, validatePlugin, type ScannerPlugin } from "../packages/plugin-sdk/src/index.js";

describe("plugin SDK trust boundary", () => {
  it("rejects shell expressions as executable names", () => {
    const plugin = { apiVersion: pluginApiVersion, id: "unsafe", displayName: "Unsafe", executable: "tool; rm", license: "MIT", trust: "external-executable", async scan() { return { findings: [], errors: [], status: { name: "unsafe", available: true, status: "completed" } }; } } satisfies ScannerPlugin;
    expect(validatePlugin(plugin).join(" ")).toContain("shell expression");
  });
});
