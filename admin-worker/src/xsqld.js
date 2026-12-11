import { base64ToBytes, bytesToUuid, uuidToBase64 } from "./crypto.js";

/**
 * Wrap a UUID string as an Hrana 16-byte BLOB parameter.
 */
export function uuidBlob(uuidStr) {
  if (!uuidStr || uuidStr === "*") return null;
  return { __hrana_blob: true, base64: uuidToBase64(uuidStr) };
}

/**
 * Lightweight XSQLD Hrana-over-HTTP (/v2/pipeline) client for Cloudflare Workers.
 * Automatically decodes 16-byte BLOB columns into canonical hyphenated UUID strings.
 */
export async function xsqldQuery(env, sql, args = []) {
  const url = `${env.XSQLD_DB_URL.replace(/\/$/, "")}/v2/pipeline`;
  const hranaArgs = args.map((v) => {
    if (v === null || v === undefined) return { type: "null" };
    if (typeof v === "object" && v.__hrana_blob) {
      return { type: "blob", base64: v.base64 };
    }
    if (typeof v === "number") return { type: "integer", value: String(Math.trunc(v)) };
    return { type: "text", value: String(v) };
  });

  const resp = await fetch(url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.XSQLD_KEY}`,
      "content-type": "application/json",
      "x-xsqld-read": "primary",
    },
    body: JSON.stringify({
      requests: [
        { type: "execute", stmt: { sql, args: hranaArgs } },
        { type: "close" },
      ],
    }),
    signal: AbortSignal.timeout(10000),
  });

  if (!resp.ok) {
    const txt = await resp.text();
    throw new Error(`XSQLD HTTP ${resp.status}: ${txt}`);
  }

  const data = await resp.json();
  const first = data?.results?.[0];
  if (!first || first.type === "error") {
    throw new Error(`XSQLD SQL error: ${JSON.stringify(first?.error ?? data)}`);
  }

  const res = first.response?.result;
  const cols = (res?.cols ?? []).map((c, i) => c.name || `col_${i}`);
  const rows = (res?.rows ?? []).map((rawRow) => {
    const obj = {};
    for (let i = 0; i < cols.length; i++) {
      const cell = rawRow[i];
      if (!cell || cell.type === "null") {
        obj[cols[i]] = null;
      } else if (cell.type === "integer") {
        obj[cols[i]] = Number(cell.value);
      } else if (cell.type === "blob" && cell.base64) {
        const bytes = base64ToBytes(cell.base64);
        obj[cols[i]] = bytes.length === 16 ? bytesToUuid(bytes) : cell.base64;
      } else {
        obj[cols[i]] = cell.value;
      }
    }
    return obj;
  });

  return { rows, affected: res?.affected_row_count ?? 0 };
}
