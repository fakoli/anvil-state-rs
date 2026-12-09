import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  assertNoSymlinkParentChain,
  assertRegularNonSymlink,
  atomicWriteUtf8,
  parseCodegenArgs,
  readBoundedBufferNoFollow,
} from "./fs-safe.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(WEB_ROOT, "..", "..");
const TOKENS_PATH = path.join(REPO_ROOT, "contracts", "design-tokens.json");
const OUT_PATH = path.join(WEB_ROOT, "src", "styles", "tokens.css");
const MAX_CONTRACT_BYTES = 1_048_576;

function toKebab(key) {
  return key.replaceAll("_", "-");
}

export function renderTokensCss(spec) {
  const lines = [
    "/* Generated from contracts/design-tokens.json — do not edit manually. */",
    "",
    ":root {",
  ];

  for (const [key, val] of Object.entries(spec.layout_px)) {
    const unit = key.endsWith("_percent") ? "%" : "px";
    lines.push(`  --layout-${toKebab(key)}: ${val}${unit};`);
  }
  for (const [key, val] of Object.entries(spec.spacing_px)) {
    lines.push(`  --space-${toKebab(key)}: ${val}px;`);
  }
  for (const [key, val] of Object.entries(spec.typography_px)) {
    lines.push(`  --text-${toKebab(key)}: ${val}px;`);
  }
  lines.push("}");

  for (const themeId of ["forge_dark", "drafting_table"]) {
    const theme = spec.themes[themeId];
    if (!theme) {
      throw new Error(`Missing required theme: ${themeId}`);
    }
    lines.push("");
    lines.push(`:root[data-theme="${themeId}"] {`);
    lines.push(`  color-scheme: ${theme.appearance};`);
    lines.push(`  --radius: ${theme.radius_px}px;`);
    for (const [fontKey, fontVal] of Object.entries(theme.fonts)) {
      lines.push(`  --font-${toKebab(fontKey)}: ${fontVal};`);
    }
    for (const [shadowKey, shadowVal] of Object.entries(theme.shadows)) {
      lines.push(`  --shadow-${toKebab(shadowKey)}: ${shadowVal};`);
    }
    for (const [colorKey, colorSpec] of Object.entries(theme.colors)) {
      lines.push(`  --${toKebab(colorKey)}: ${colorSpec.css};`);
    }
    lines.push("}");
  }

  return lines.join("\n") + "\n";
}

function main(argv = process.argv.slice(2)) {
  const { checkMode, outPath } = parseCodegenArgs(argv, OUT_PATH);
  assertNoSymlinkParentChain(REPO_ROOT, TOKENS_PATH);
  const raw = readBoundedBufferNoFollow(TOKENS_PATH, MAX_CONTRACT_BYTES).toString("utf8");
  const rendered = renderTokensCss(JSON.parse(raw));

  if (checkMode) {
    assertNoSymlinkParentChain(WEB_ROOT, outPath, { allowMissingParent: true });
    const stat = assertRegularNonSymlink(outPath, { allowMissing: true });
    if (stat === null) {
      console.error(`Missing generated token CSS at ${path.relative(REPO_ROOT, outPath)}`);
      process.exit(1);
    }
    const existing = readBoundedBufferNoFollow(outPath, MAX_CONTRACT_BYTES);
    if (!existing.equals(Buffer.from(rendered, "utf8"))) {
      console.error(
        `Stale generated token CSS at ${path.relative(REPO_ROOT, outPath)}; run npm run generate:tokens`,
      );
      process.exit(1);
    }
    process.exit(0);
  }

  atomicWriteUtf8(WEB_ROOT, outPath, rendered);
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main();
}
