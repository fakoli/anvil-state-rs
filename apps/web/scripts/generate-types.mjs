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
const OPENAPI_PATH = path.join(REPO_ROOT, "contracts", "api-v2.openapi.json");
const OUT_PATH = path.join(WEB_ROOT, "src", "api", "schema.generated.ts");
const MAX_CONTRACT_BYTES = 4 * 1_048_576;

function formatPropKey(key) {
  return /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(key) ? key : JSON.stringify(key);
}

export function schemaToTs(schema, indent = "  ") {
  if (!schema || typeof schema !== "object") {
    return "unknown";
  }
  if (typeof schema.$ref === "string") {
    return schema.$ref.replace(/^#\/components\/schemas\//, "");
  }
  if (Object.hasOwn(schema, "const")) {
    return JSON.stringify(schema.const);
  }
  if (Array.isArray(schema.enum)) {
    return schema.enum.map((val) => JSON.stringify(val)).join(" | ");
  }
  for (const combinator of ["anyOf", "oneOf"]) {
    if (Array.isArray(schema[combinator])) {
      const members = [...new Set(schema[combinator].map((sub) => schemaToTs(sub, indent)))];
      return members.join(" | ");
    }
  }
  if (Array.isArray(schema.type)) {
    return [...new Set(schema.type.map((t) => schemaToTs({ ...schema, type: t }, indent)))].join(
      " | ",
    );
  }

  switch (schema.type) {
    case "null":
      return "null";
    case "boolean":
      return "boolean";
    case "integer":
    case "number":
      return "number";
    case "string":
      return "string";
    case "array": {
      const inner = schemaToTs(schema.items, indent);
      const wrapped = inner.includes("|") && !inner.startsWith("(") ? `(${inner})` : inner;
      return `${wrapped}[]`;
    }
    case "object": {
      const props = schema.properties ?? {};
      const propEntries = Object.entries(props);
      if (propEntries.length === 0) {
        if (schema.additionalProperties && typeof schema.additionalProperties === "object") {
          return `Record<string, ${schemaToTs(schema.additionalProperties, indent)}>`;
        }
        return "Record<string, unknown>";
      }
      const requiredSet = new Set(Array.isArray(schema.required) ? schema.required : []);
      const innerIndent = `${indent}  `;
      const fields = propEntries
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([propName, propSchema]) => {
          const opt = requiredSet.has(propName) ? "" : "?";
          return `${innerIndent}${formatPropKey(propName)}${opt}: ${schemaToTs(propSchema, innerIndent)};`;
        });
      if (schema.additionalProperties === true) {
        fields.push(`${innerIndent}[key: string]: unknown;`);
      }
      return `{\n${fields.join("\n")}\n${indent}}`;
    }
    default:
      return "unknown";
  }
}

// Missing optional fields are valid. When present, their nested records must
// still satisfy the same response contract as required fields.
function requiredShape(schema, schemas) {
  if (schema.$ref) return requiredShape(schemas[schemaToTs(schema)], schemas);
  if (schema.anyOf?.length === 2 && schema.anyOf[1].type === "null") {
    return { $nullable: requiredShape(schema.anyOf[0], schemas) };
  }
  if (schema.type === "array") return [requiredShape(schema.items, schemas)];
  if (schema.type === "object") {
    if (typeof schema.additionalProperties === "object") {
      return { $values: requiredShape(schema.additionalProperties, schemas) };
    }
    const required = new Set(schema.required);
    return Object.fromEntries(Object.entries(schema.properties ?? {}).map(([key, field]) => [
      required.has(key) ? key : key + "?", requiredShape(field, schemas),
    ]));
  }
  if (["string", "number", "integer", "boolean"].includes(schema.type)) return schema.type;
  throw new Error(`Unsupported mandatory response field: ${JSON.stringify(schema)}`);
}

export function renderTypesTs(spec) {
  const schemas = spec.components?.schemas ?? {};
  const names = Object.keys(schemas).sort((a, b) => a.localeCompare(b));
  const serverUrl = spec.servers?.[0]?.url ?? "http://127.0.0.1:8780";

  const lines = [
    "/* Generated from contracts/api-v2.openapi.json — do not edit manually. */",
    "",
    `export const API_V2_DEFAULT_BASE_URL = ${JSON.stringify(serverUrl)} as const;`,
    `export const API_V2_VERSION = ${JSON.stringify(spec.info?.version ?? "2.0")} as const;`,
    "",
  ];

  for (const name of names) {
    const schema = schemas[name];
    const props = schema?.properties;
    if (
      schema?.type === "object" &&
      props &&
      Object.keys(props).length > 0 &&
      !schema.anyOf &&
      !schema.oneOf
    ) {
      const requiredSet = new Set(Array.isArray(schema.required) ? schema.required : []);
      lines.push(`export interface ${name} {`);
      for (const [propName, propSchema] of Object.entries(props).sort(([a], [b]) =>
        a.localeCompare(b),
      )) {
        const opt = requiredSet.has(propName) ? "" : "?";
        lines.push(`  ${formatPropKey(propName)}${opt}: ${schemaToTs(propSchema, "  ")};`);
      }
      lines.push("}");
    } else {
      lines.push(`export type ${name} = ${schemaToTs(schema, "")};`);
    }
    lines.push("");
  }

  const confirmTaskSchema =
    spec.paths?.["/api/v2/repositories/{repository_id}/tasks/{prd_id}/{task_id}/confirm"]?.post
      ?.responses?.["200"]?.content?.["application/json"]?.schema;
  if (confirmTaskSchema) {
    lines.push(`export type ConfirmTaskActionOutcomeV2 = ${schemaToTs(confirmTaskSchema, "")};`);
    lines.push("");
  }

  const responses = new Set();
  for (const path of Object.values(spec.paths)) {
    for (const operation of Object.values(path)) {
      for (const [status, response] of Object.entries(operation.responses ?? {})) {
        const result = response.content?.["application/json"]?.schema;
        if (!status.startsWith("2") || !result) continue;
        for (const variant of result.oneOf ?? [result]) responses.add(schemaToTs(variant));
      }
    }
  }
  const responseNames = [...responses].sort();
  lines.push("export interface JsonResponses {", "  ConfirmTaskActionOutcomeV2: ConfirmTaskActionOutcomeV2;");
  for (const name of responseNames) lines.push(`  ${name}: ${name};`);
  lines.push("}", "", "export const REQUIRED_RESPONSE_FIELDS = {");
  for (const name of responseNames) {
    const fields = requiredShape(schemas[name], schemas);
    lines.push(`  ${name}: ${JSON.stringify(fields)},`);
  }
  lines.push("} as const;", "");
  const actions = schemas.TaskActionPreviewRequestV2.properties.action.enum;
  lines.push(`export const TASK_ACTIONS = ${JSON.stringify(actions)} as const;`, "");

  return lines.join("\n");
}

function main(argv = process.argv.slice(2)) {
  const { checkMode, outPath } = parseCodegenArgs(argv, OUT_PATH);
  assertNoSymlinkParentChain(REPO_ROOT, OPENAPI_PATH);
  const raw = readBoundedBufferNoFollow(OPENAPI_PATH, MAX_CONTRACT_BYTES).toString("utf8");
  const rendered = renderTypesTs(JSON.parse(raw));

  if (checkMode) {
    assertNoSymlinkParentChain(WEB_ROOT, outPath, { allowMissingParent: true });
    const stat = assertRegularNonSymlink(outPath, { allowMissing: true });
    if (stat === null) {
      console.error(`Missing generated schema TS at ${path.relative(REPO_ROOT, outPath)}`);
      process.exit(1);
    }
    const existing = readBoundedBufferNoFollow(outPath, MAX_CONTRACT_BYTES);
    if (!existing.equals(Buffer.from(rendered, "utf8"))) {
      console.error(
        `Stale generated schema TS at ${path.relative(REPO_ROOT, outPath)}; run npm run generate:types`,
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
