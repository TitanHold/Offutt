import {
  CATALOG_SCHEMA_VERSION,
  MAX_OMAHA_REQUEST_BYTES,
  findPayloadInCatalog,
  normalizeChannelName,
  parseByteRange,
  parseOmahaRequest,
  renderOmahaResponse,
  resolveUpdate,
  validatePayloadFilename,
  type Catalog,
  type SignedCatalogEnvelope,
} from "./omaha";

export interface Env {
  OFFUTT_BUCKET: R2Bucket;
}

interface LoadedCatalog {
  envelope: SignedCatalogEnvelope;
  catalog: Catalog;
  expired: boolean;
}

const SECURITY_HEADERS: Record<string, string> = {
  "permissions-policy": "browsing-topics=(), interest-cohort=()",
  "strict-transport-security": "max-age=63072000; includeSubDomains; preload",
  "content-security-policy": "default-src 'none'",
  "referrer-policy": "no-referrer",
  "x-frame-options": "DENY",
  "x-content-type-options": "nosniff",
};

function withSecurityHeaders(init: HeadersInit = {}): Headers {
  const h = new Headers(init);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
    h.set(k, v);
  }
  return h;
}

function jsonResponse(body: unknown, status = 200, extraHeaders: HeadersInit = {}): Response {
  const headers = withSecurityHeaders(extraHeaders);
  headers.set("content-type", "application/json; charset=utf-8");
  return new Response(JSON.stringify(body), { status, headers });
}

function catalogExpiredResponse(): Response {
  return jsonResponse(
    { error: "signed catalog expired; refusing to serve potentially frozen metadata" },
    503,
    { "retry-after": "300", "cache-control": "no-store" },
  );
}

async function loadCatalog(bucket: R2Bucket, nowMs: number): Promise<LoadedCatalog | null> {
  const obj = await bucket.get("catalog.json");
  if (!obj) return null;
  const envelope = (await obj.json()) as SignedCatalogEnvelope;
  if (!envelope || typeof envelope.catalog_json !== "string") {
    throw new Error("invalid signed catalog envelope in R2");
  }
  const catalog = JSON.parse(envelope.catalog_json) as Catalog;
  if (catalog.schema_version !== CATALOG_SCHEMA_VERSION) {
    throw new Error(`unsupported catalog schema_version ${catalog.schema_version}`);
  }
  const expiresMs = Date.parse(catalog.expires_at);
  if (!Number.isFinite(expiresMs)) {
    throw new Error("invalid catalog expires_at timestamp");
  }
  return {
    envelope,
    catalog,
    expired: nowMs > expiresMs,
  };
}

async function readBoundedBody(request: Request, maxBytes: number): Promise<string | null> {
  const contentLen = request.headers.get("content-length");
  if (contentLen && Number(contentLen) > maxBytes) {
    return null;
  }
  if (!request.body) {
    return "";
  }
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(merged);
}

function getCodebaseUrl(request: Request): string {
  const url = new URL(request.url);
  return `${url.origin}/payloads/`;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;
    const nowMs = Date.now();

    try {
      if (path === "/healthz" && (method === "GET" || method === "HEAD")) {
        const loaded = await loadCatalog(env.OFFUTT_BUCKET, nowMs);
        if (!loaded) {
          return jsonResponse(
            {
              status: "catalog_missing",
              detail: "upload signed catalog.json to R2 bucket offutt-updates",
            },
            503,
            { "cache-control": "no-store", "retry-after": "300" },
          );
        }
        return jsonResponse(
          {
            status: loaded.expired ? "expired" : "healthy",
            epoch: loaded.catalog.epoch,
            generated_at: loaded.catalog.generated_at,
            expires_at: loaded.catalog.expires_at,
            loaded_at: new Date(nowMs).toISOString(),
          },
          loaded.expired ? 503 : 200,
          { "cache-control": "no-store" },
        );
      }

      if (path === "/service/update2" && method === "POST") {
        let xmlStr: string | null;
        try {
          xmlStr = await readBoundedBody(request, MAX_OMAHA_REQUEST_BYTES);
        } catch {
          return new Response("Omaha request must be valid UTF-8", {
            status: 400,
            headers: withSecurityHeaders({ "content-type": "text/plain; charset=utf-8" }),
          });
        }
        if (xmlStr === null) {
          return new Response("Omaha request exceeds body size limit", {
            status: 413,
            headers: withSecurityHeaders({ "content-type": "text/plain; charset=utf-8" }),
          });
        }

        let req;
        try {
          req = parseOmahaRequest(xmlStr, MAX_OMAHA_REQUEST_BYTES);
        } catch (err) {
          const status = err instanceof RangeError ? 413 : 400;
          const msg = err instanceof Error ? err.message : "invalid Omaha XML";
          return new Response(`invalid Omaha XML: ${msg}`, {
            status,
            headers: withSecurityHeaders({ "content-type": "text/plain; charset=utf-8" }),
          });
        }

        const loaded = await loadCatalog(env.OFFUTT_BUCKET, nowMs);
        if (!loaded || loaded.expired) {
          return catalogExpiredResponse();
        }

        const codebaseUrl = getCodebaseUrl(request);
        const outcomes = [];
        for (const app of req.apps) {
          outcomes.push(await resolveUpdate(loaded.catalog, app, codebaseUrl));
        }
        const xml = renderOmahaResponse(outcomes, loaded.envelope, loaded.catalog, nowMs);
        return new Response(xml, {
          status: 200,
          headers: withSecurityHeaders({
            "content-type": "application/xml; charset=utf-8",
            "cache-control": "no-store",
          }),
        });
      }

      if (path === "/api/v1/channels" && (method === "GET" || method === "HEAD")) {
        const loaded = await loadCatalog(env.OFFUTT_BUCKET, nowMs);
        if (!loaded) {
          return jsonResponse({ error: "signed catalog not uploaded" }, 503, {
            "cache-control": "no-store",
            "retry-after": "300",
          });
        }
        const channels: Record<string, unknown> = {};
        for (const [name, ch] of Object.entries(loaded.catalog.channels)) {
          channels[name] = {
            name: ch.name,
            latest_version: ch.latest_version,
            min_allowed_version: ch.min_allowed_version,
            release_count: Object.keys(ch.releases).length,
          };
        }
        return jsonResponse(
          {
            schema_version: loaded.catalog.schema_version,
            signing_profile: loaded.envelope.signing_profile ?? "hybrid_ed25519_mldsa87",
            epoch: loaded.catalog.epoch,
            app_id: loaded.catalog.app_id,
            board: loaded.catalog.board,
            generated_at: loaded.catalog.generated_at,
            expires_at: loaded.catalog.expires_at,
            expired: loaded.expired,
            ...(loaded.envelope.key_id ? { key_id: loaded.envelope.key_id } : {}),
            ...(loaded.envelope.p384_key_id ? { p384_key_id: loaded.envelope.p384_key_id } : {}),
            pqc_key_id: loaded.envelope.pqc_key_id,
            channels,
          },
          200,
          { "cache-control": "no-cache" },
        );
      }

      const latestMatch = /^\/api\/v1\/channels\/([^/]+)\/latest$/.exec(path);
      if (latestMatch && latestMatch[1] !== undefined && (method === "GET" || method === "HEAD")) {
        let decodedChannel: string;
        try {
          decodedChannel = decodeURIComponent(latestMatch[1]);
        } catch {
          return jsonResponse({ error: "invalid channel percent-encoding" }, 400);
        }
        const loaded = await loadCatalog(env.OFFUTT_BUCKET, nowMs);
        if (!loaded || loaded.expired) {
          return catalogExpiredResponse();
        }
        const channelName = normalizeChannelName(decodedChannel);
        const channel = loaded.catalog.channels[channelName];
        if (!channel) {
          return jsonResponse({ error: `unknown channel '${channelName}'` }, 404);
        }
        if (!channel.latest_version) {
          return jsonResponse(
            { error: `channel '${channelName}' has no published releases` },
            404,
          );
        }
        const release = channel.releases[channel.latest_version];
        if (!release) {
          return jsonResponse({ error: "catalog inconsistency: latest version missing" }, 500);
        }
        return jsonResponse(
          {
            channel: channel.name,
            signing_profile: loaded.envelope.signing_profile ?? "hybrid_ed25519_mldsa87",
            epoch: loaded.catalog.epoch,
            app_id: loaded.catalog.app_id,
            board: loaded.catalog.board,
            expires_at: loaded.catalog.expires_at,
            expired: loaded.expired,
            ...(loaded.envelope.key_id ? { key_id: loaded.envelope.key_id } : {}),
            ...(loaded.envelope.p384_key_id ? { p384_key_id: loaded.envelope.p384_key_id } : {}),
            pqc_key_id: loaded.envelope.pqc_key_id,
            ...(loaded.envelope.signature_ed25519
              ? { catalog_signature_ed25519: loaded.envelope.signature_ed25519 }
              : {}),
            ...(loaded.envelope.signature_p384
              ? { catalog_signature_p384: loaded.envelope.signature_p384 }
              : {}),
            catalog_signature_ml_dsa_87: loaded.envelope.signature_ml_dsa_87,
            codebase_url: getCodebaseUrl(request),
            release,
          },
          200,
          { "cache-control": "no-cache" },
        );
      }

      if (path === "/api/v1/catalog.json" && (method === "GET" || method === "HEAD")) {
        const loaded = await loadCatalog(env.OFFUTT_BUCKET, nowMs);
        if (!loaded || loaded.expired) {
          return catalogExpiredResponse();
        }
        return jsonResponse(loaded.envelope, 200, { "cache-control": "no-cache" });
      }

      if (path.startsWith("/payloads/") && (method === "GET" || method === "HEAD")) {
        const filename = path.slice("/payloads/".length);
        const invalidReason = validatePayloadFilename(filename);
        if (invalidReason) {
          return jsonResponse({ error: invalidReason }, 400);
        }

        const loaded = await loadCatalog(env.OFFUTT_BUCKET, nowMs);
        if (!loaded || loaded.expired) {
          return catalogExpiredResponse();
        }

        const artifact = findPayloadInCatalog(loaded.catalog, filename);
        if (!artifact) {
          return jsonResponse(
            { error: `payload '${filename}' not present in signed catalog` },
            404,
          );
        }

        const key = `payloads/${filename}`;
        const head = await env.OFFUTT_BUCKET.head(key);
        if (!head) {
          return jsonResponse({ error: `payload '${filename}' not found in storage` }, 404);
        }
        if (head.size !== artifact.size) {
          return jsonResponse(
            { error: "payload file size does not match signed catalog metadata" },
            503,
            { "cache-control": "no-store" },
          );
        }

        const etag = `"${artifact.sha256_hex}"`;
        const ifRange = request.headers.get("if-range");
        const ifRangeMatches = !ifRange || ifRange.trim() === etag;
        const rangeHeader = ifRangeMatches ? request.headers.get("range") : null;

        if (rangeHeader) {
          const parsed = parseByteRange(rangeHeader, head.size);
          if (!parsed) {
            return new Response(null, {
              status: 416,
              headers: withSecurityHeaders({ "content-range": `bytes */${head.size}` }),
            });
          }
          const [start, end] = parsed;
          const length = end - start + 1;
          const baseHeaders = withSecurityHeaders({
            "content-type": "application/octet-stream",
            "accept-ranges": "bytes",
            "content-length": String(length),
            "content-range": `bytes ${start}-${end}/${head.size}`,
            etag,
            "cache-control": "public, max-age=31536000, immutable",
          });
          if (method === "HEAD") {
            return new Response(null, { status: 206, headers: baseHeaders });
          }
          const obj = await env.OFFUTT_BUCKET.get(key, { range: { offset: start, length } });
          if (!obj) {
            return jsonResponse({ error: `payload '${filename}' not found in storage` }, 404);
          }
          return new Response(obj.body, { status: 206, headers: baseHeaders });
        }

        const baseHeaders = withSecurityHeaders({
          "content-type": "application/octet-stream",
          "accept-ranges": "bytes",
          "content-length": String(head.size),
          etag,
          "cache-control": "public, max-age=31536000, immutable",
        });
        if (method === "HEAD") {
          return new Response(null, { status: 200, headers: baseHeaders });
        }
        const obj = await env.OFFUTT_BUCKET.get(key);
        if (!obj) {
          return jsonResponse({ error: `payload '${filename}' not found in storage` }, 404);
        }
        return new Response(obj.body, { status: 200, headers: baseHeaders });
      }

      return jsonResponse({ error: "not found" }, 404);
    } catch (err) {
      console.error(JSON.stringify({ event: "offutt_edge_error", path, method, error: String(err) }));
      return jsonResponse({ error: "internal server error" }, 500, { "cache-control": "no-store" });
    }
  },
};
