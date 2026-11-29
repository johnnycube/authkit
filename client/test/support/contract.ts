// Validates requests and responses against api/openapi.yaml.
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { Ajv2020 } from "ajv/dist/2020.js";
import { parse } from "yaml";

const require = createRequire(import.meta.url);
const addFormats = require("ajv-formats") as (ajv: Ajv2020) => Ajv2020;

const specPath = fileURLToPath(new URL("../../../api/openapi.yaml", import.meta.url));

interface Operation {
  operationId: string;
  requestBody?: { $ref?: string; content?: Record<string, unknown> };
  responses: Record<string, { $ref?: string; content?: Record<string, unknown> }>;
}

export const spec = parse(readFileSync(specPath, "utf8")) as {
  paths: Record<string, Record<string, Operation>>;
};

const ajv = new Ajv2020({ strict: false, allErrors: true });
addFormats(ajv);
ajv.addSchema(spec as object, "openapi");

const esc = (s: string) => s.replace(/~/g, "~0").replace(/\//g, "~1");

export interface MatchedOperation {
  operationId: string;
  template: string;
  method: string;
  params: Record<string, string>;
  op: Operation;
}

/** Finds the documented operation for a method and path, or undefined. */
export function matchOperation(method: string, path: string): MatchedOperation | undefined {
  const m = method.toLowerCase();
  for (const [template, item] of Object.entries(spec.paths)) {
    const op = item[m];
    if (!op) continue;
    const names: string[] = [];
    const re = new RegExp(
      `^${template.replace(/\{(\w+)\}/g, (_, n: string) => {
        names.push(n);
        return "([^/]+)";
      })}$`,
    );
    const hit = re.exec(path);
    if (hit) {
      const params: Record<string, string> = {};
      names.forEach((n, i) => {
        params[n] = decodeURIComponent(hit[i + 1] ?? "");
      });
      return { operationId: op.operationId, template, method: m, params, op };
    }
  }
  return undefined;
}

function check(pointer: string, value: unknown, what: string): void {
  const validate = ajv.getSchema(`openapi${pointer}`);
  if (!validate) {
    throw new Error(`contract: no schema at ${pointer}`);
  }
  if (!validate(value)) {
    throw new Error(`contract: ${what} does not match ${pointer}: ${ajv.errorsText(validate.errors)}`);
  }
}

/** Throws unless body is a valid request body of the operation. */
export function validateRequest(m: MatchedOperation, body: unknown): void {
  const rb = m.op.requestBody;
  if (!rb) {
    if (body !== undefined) {
      throw new Error(`contract: ${m.operationId} takes no body, got ${JSON.stringify(body)}`);
    }
    return;
  }
  const base = rb.$ref ? rb.$ref : `#/paths/${esc(m.template)}/${m.method}/requestBody`;
  check(`${base}/content/application~1json/schema`, body, `${m.operationId} request`);
}

/** Throws unless body is a documented response of the operation for status. */
export function validateResponse(m: MatchedOperation, status: number, body: unknown): void {
  const r = m.op.responses[String(status)];
  if (!r) {
    if (status >= 400) {
      check("#/components/schemas/Error", body, `${m.operationId} ${status}`);
      return;
    }
    throw new Error(`contract: ${m.operationId} does not document status ${status}`);
  }
  const base = r.$ref ? r.$ref : `#/paths/${esc(m.template)}/${m.method}/responses/${status}`;
  const content = r.$ref ? undefined : r.content;
  if (!r.$ref && !content) {
    if (body !== undefined) {
      throw new Error(`contract: ${m.operationId} ${status} has no body, got ${JSON.stringify(body)}`);
    }
    return;
  }
  check(`${base}/content/application~1json/schema`, body, `${m.operationId} ${status} response`);
}

/** Every documented operationId. */
export function operationIds(): string[] {
  return Object.values(spec.paths).flatMap((item) => Object.values(item).map((op) => op.operationId));
}
