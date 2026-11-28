import type { Finding, ScannerStatus } from "../../security-core/src/types.js";

export const pluginApiVersion = "1.0.0" as const;

export interface ScannerContext {
  root: string;
  online: boolean;
  timeoutMs: number;
  maxOutputBytes: number;
}

export interface ScannerOutput {
  findings: Finding[];
  status: ScannerStatus;
  errors: string[];
}

export interface ScannerPlugin {
  apiVersion: typeof pluginApiVersion;
  id: string;
  displayName: string;
  executable: string;
  license: string;
  trust: "external-executable";
  scan(context: ScannerContext): Promise<ScannerOutput>;
}

export function validatePlugin(plugin: ScannerPlugin): string[] {
  const errors: string[] = [];
  if (plugin.apiVersion !== pluginApiVersion) errors.push(`Unsupported plugin API ${plugin.apiVersion}`);
  if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(plugin.id)) errors.push("Plugin id must be lowercase kebab-case");
  if (!plugin.executable || /[\s;&|`$]/.test(plugin.executable)) errors.push("Executable must be a single program name or absolute path, not a shell expression");
  if (plugin.trust !== "external-executable") errors.push("Executable plugins must declare the external-executable trust boundary");
  return errors;
}
