import path from "node:path";

function escapeRegex(value: string): string {
  return value.replace(/[|\\{}()[\]^$+?.]/g, "\\$&");
}

export function matchGlob(file: string, pattern: string): boolean {
  const normalized = file.split(path.sep).join("/").replace(/^\.\//, "");
  const clean = pattern.split(path.sep).join("/").replace(/^\.\//, "");
  if (clean.endsWith("/**")) {
    const directory = clean.slice(0, -3).replace(/\/$/, "");
    if (normalized === directory || normalized.startsWith(`${directory}/`)) return true;
  }
  let source = "";
  for (let index = 0; index < clean.length; index += 1) {
    const character = clean[index] ?? "";
    const next = clean[index + 1];
    if (character === "*" && next === "*") {
      source += ".*";
      index += 1;
    } else if (character === "*") {
      source += "[^/]*";
    } else if (character === "?") {
      source += "[^/]";
    } else {
      source += escapeRegex(character);
    }
  }
  return new RegExp(`^(?:${source})(?:/.*)?$`).test(normalized);
}

export function matchesAny(file: string, patterns: string[]): boolean {
  return patterns.some((pattern) => matchGlob(file, pattern));
}
