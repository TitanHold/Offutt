export const MAX_OMAHA_REQUEST_BYTES = 64 * 1024;
export const MAX_OMAHA_APPS = 16;
export const CATALOG_SCHEMA_VERSION = 3;

export type SigningProfile =
  | "hybrid_ed25519_mldsa87"
  | "hybrid_p384_mldsa87"
  | "pure_mldsa87";

export function omahaProfileAttr(profile: SigningProfile): string {
  switch (profile) {
    case "hybrid_ed25519_mldsa87":
      return "ed25519+mldsa87";
    case "hybrid_p384_mldsa87":
      return "ecdsa-p384+mldsa87";
    case "pure_mldsa87":
      return "mldsa87";
  }
}

export interface PayloadArtifact {
  filename: string;
  size: number;
  sha256_b64: string;
  sha256_hex: string;
  sha512_b64: string;
  sha512_hex: string;
  metadata_size: number;
  metadata_signature_rsa: string;
  payload_signature_ed25519?: string | null;
  payload_signature_p384?: string | null;
  payload_signature_ml_dsa_87: string;
  is_delta: boolean;
  source_version: string | null;
}

export interface ReleaseEntry {
  version: string;
  published_at: string;
  rollout_percentage: number;
  max_days_to_scatter: number;
  deadline: string | null;
  full_payload: PayloadArtifact;
  delta_payloads: Record<string, PayloadArtifact>;
  release_notes_url: string | null;
}

export interface ChannelState {
  name: string;
  latest_version: string | null;
  min_allowed_version: string | null;
  releases: Record<string, ReleaseEntry>;
}

export interface Catalog {
  schema_version: number;
  epoch: number;
  generated_at: string;
  expires_at: string;
  app_id: string;
  board: string;
  rsa_public_key_pem: string;
  channels: Record<string, ChannelState>;
}

export interface SignedCatalogEnvelope {
  catalog_json: string;
  signing_profile?: SigningProfile | null;
  signature_ed25519?: string | null;
  key_id?: string | null;
  signature_p384?: string | null;
  p384_key_id?: string | null;
  signature_ml_dsa_87: string;
  pqc_key_id: string;
  freshness_signature_ed25519?: string | null;
  freshness_signature_p384?: string | null;
  freshness_signature_ml_dsa_87: string;
}

export interface OmahaAppRequest {
  app_id: string;
  version: string;
  track?: string;
  board?: string;
  cohort?: string;
  delta_okay: boolean;
  has_updatecheck: boolean;
}

export interface OmahaRequest {
  protocol: string;
  updater?: string;
  updater_version?: string;
  os_platform?: string;
  os_version?: string;
  apps: OmahaAppRequest[];
}

export interface UpdateDirective {
  app_id: string;
  target_version: string;
  codebase_url: string;
  payload: PayloadArtifact;
  max_days_to_scatter: number;
  deadline: string | null;
}

export type OmahaAppOutcome =
  | { kind: "update"; directive: UpdateDirective }
  | { kind: "noupdate"; app_id: string }
  | { kind: "unknown"; app_id: string };

export function normalizeChannelName(track: string): string {
  const lower = track.trim().toLowerCase();
  return lower.endsWith("-channel") ? lower.slice(0, -"-channel".length) : lower;
}

export function validatePayloadFilename(name: string): string | null {
  if (name.length === 0 || name.length > 200) {
    return "filename must be 1..=200 characters";
  }
  if (
    name.startsWith(".") ||
    name.includes("..") ||
    name.includes("/") ||
    name.includes("\\")
  ) {
    return `unsafe path sequence in filename '${name}'`;
  }
  if (!/^[A-Za-z0-9._-]+$/.test(name)) {
    return `unsupported character in filename '${name}'`;
  }
  return null;
}

export function findPayloadInCatalog(
  catalog: Catalog,
  filename: string,
): PayloadArtifact | null {
  for (const ch of Object.values(catalog.channels)) {
    for (const rel of Object.values(ch.releases)) {
      if (rel.full_payload.filename === filename) {
        return rel.full_payload;
      }
      for (const delta of Object.values(rel.delta_payloads)) {
        if (delta.filename === filename) {
          return delta;
        }
      }
    }
  }
  return null;
}

export function parseReleaseVersion(raw: string): bigint[] | null {
  const trimmed = raw.trim();
  if (!/^[0-9]+(?:\.[0-9]+){0,3}$/.test(trimmed)) {
    return null;
  }
  const parts = trimmed.split(".").map((p) => BigInt(p));
  while (parts.length < 4) {
    parts.push(0n);
  }
  return parts;
}

export function compareVersions(a: bigint[], b: bigint[]): number {
  for (let i = 0; i < 4; i++) {
    const av = a[i] ?? 0n;
    const bv = b[i] ?? 0n;
    if (av < bv) return -1;
    if (av > bv) return 1;
  }
  return 0;
}

function decodeXmlEntities(input: string): string {
  return input
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, "&");
}

function escapeXmlAttr(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/'/g, "&apos;");
}

function parseAttributes(rawAttrs: string): Record<string, string> {
  const attrs: Record<string, string> = {};
  const attrRe = /([A-Za-z_:][A-Za-z0-9_.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
  let m: RegExpExecArray | null;
  while ((m = attrRe.exec(rawAttrs)) !== null) {
    const key = m[1];
    const val = m[2] !== undefined ? m[2] : m[3];
    if (key !== undefined && val !== undefined) {
      attrs[key] = decodeXmlEntities(val);
    }
  }
  return attrs;
}

export function parseOmahaRequest(
  xml: string,
  maxBytes: number = MAX_OMAHA_REQUEST_BYTES,
): OmahaRequest {
  const byteLen = new TextEncoder().encode(xml).byteLength;
  if (byteLen > maxBytes) {
    throw new RangeError("payload too large");
  }
  const trimmed = xml.trim();
  if (!trimmed) {
    throw new Error("empty request body");
  }
  const upper = trimmed.toUpperCase();
  if (upper.includes("<!DOCTYPE") || upper.includes("<!ENTITY")) {
    throw new Error("DTD and entity declarations are prohibited");
  }

  let protocol: string | undefined;
  let updater: string | undefined;
  let updater_version: string | undefined;
  let os_platform: string | undefined;
  let os_version: string | undefined;
  const apps: OmahaAppRequest[] = [];
  let currentApp: OmahaAppRequest | null = null;
  let depth = 0;

  const tagRe = /<\?[\s\S]*?\?>|<!--[\s\S]*?-->|<\/?([A-Za-z_:][A-Za-z0-9_.:-]*)([\s\S]*?)(\/?)>/g;
  let match: RegExpExecArray | null;
  while ((match = tagRe.exec(trimmed)) !== null) {
    const token = match[0];
    if (token.startsWith("<?") || token.startsWith("<!--")) {
      continue;
    }
    const isClose = token.startsWith("</");
    const tag = match[1];
    const rawAttrs = match[2] ?? "";
    const isSelfClose = match[3] === "/";

    if (isClose) {
      depth = Math.max(0, depth - 1);
      if (tag === "app" && currentApp) {
        apps.push(currentApp);
        currentApp = null;
      }
      continue;
    }

    const nextDepth = isSelfClose ? depth + 1 : ++depth;
    if (nextDepth > 32) {
      throw new Error("XML nesting exceeds maximum depth");
    }

    const attrs = parseAttributes(rawAttrs);
    if (tag === "request") {
      if (attrs.protocol !== undefined) protocol = attrs.protocol;
      if (attrs.updater !== undefined) updater = attrs.updater;
      if (attrs.updaterversion !== undefined) updater_version = attrs.updaterversion;
    } else if (tag === "os") {
      if (attrs.platform !== undefined) os_platform = attrs.platform;
      if (attrs.version !== undefined) os_version = attrs.version;
    } else if (tag === "app") {
      if (currentApp !== null) {
        throw new Error("nested <app> elements are prohibited");
      }
      if (apps.length >= MAX_OMAHA_APPS) {
        throw new Error(`request exceeds maximum of ${MAX_OMAHA_APPS} <app> elements`);
      }
      if (!attrs.appid) {
        throw new Error("missing appid attribute on <app>");
      }
      if (!attrs.version) {
        throw new Error("missing version attribute on <app>");
      }
      const deltaRaw = attrs.delta_okay ?? "";
      const appObj: OmahaAppRequest = {
        app_id: attrs.appid,
        version: attrs.version,
        track: attrs.track,
        board: attrs.board,
        cohort: attrs.cohort,
        delta_okay: deltaRaw.toLowerCase() === "true" || deltaRaw === "1",
        has_updatecheck: false,
      };
      if (isSelfClose) {
        apps.push(appObj);
      } else {
        currentApp = appObj;
      }
    } else if (tag === "updatecheck" && currentApp) {
      currentApp.has_updatecheck = true;
    }
  }

  if (currentApp !== null) {
    throw new Error("unclosed <app> element");
  }
  if (!protocol) {
    throw new Error('missing <request protocol="..."> element');
  }
  if (protocol !== "3.0") {
    throw new Error(`unsupported Omaha protocol '${protocol}' (expected '3.0')`);
  }
  if (apps.length === 0) {
    throw new Error("request contained no <app> elements");
  }

  return {
    protocol,
    updater,
    updater_version,
    os_platform,
    os_version,
    apps,
  };
}

export async function rolloutBucket(version: string, cohort: string): Promise<number> {
  const bytes = new TextEncoder().encode(`${version}:${cohort}`);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  let word = 0n;
  for (let i = 0; i < 8; i++) {
    word = (word << 8n) | BigInt(digest[i] ?? 0);
  }
  return Number((word * 100n) >> 64n);
}

export async function resolveUpdate(
  catalog: Catalog,
  app: OmahaAppRequest,
  codebaseUrl: string,
): Promise<OmahaAppOutcome> {
  if (app.app_id.toLowerCase() !== catalog.app_id.toLowerCase()) {
    return { kind: "unknown", app_id: app.app_id };
  }
  if (!app.has_updatecheck) {
    return { kind: "noupdate", app_id: app.app_id };
  }
  if (
    app.board &&
    app.board.trim() !== "" &&
    app.board.toLowerCase() !== catalog.board.toLowerCase()
  ) {
    return { kind: "noupdate", app_id: app.app_id };
  }

  const channelName = normalizeChannelName(app.track ?? "stable");
  const channel = catalog.channels[channelName];
  if (!channel || !channel.latest_version) {
    return { kind: "noupdate", app_id: app.app_id };
  }
  const latestVerStr = channel.latest_version;
  const release = channel.releases[latestVerStr];
  if (!release) {
    return { kind: "noupdate", app_id: app.app_id };
  }

  const clientVer = parseReleaseVersion(app.version);
  const latestVer = parseReleaseVersion(latestVerStr);
  if (!clientVer || !latestVer) {
    return { kind: "noupdate", app_id: app.app_id };
  }

  if (channel.min_allowed_version) {
    const minVer = parseReleaseVersion(channel.min_allowed_version);
    if (minVer && compareVersions(latestVer, minVer) < 0) {
      return { kind: "noupdate", app_id: app.app_id };
    }
  }

  if (compareVersions(clientVer, latestVer) >= 0) {
    return { kind: "noupdate", app_id: app.app_id };
  }

  if (release.rollout_percentage <= 0) {
    return { kind: "noupdate", app_id: app.app_id };
  }
  if (release.rollout_percentage < 100) {
    const bucket = await rolloutBucket(latestVerStr, app.cohort ?? "default");
    if (bucket >= release.rollout_percentage) {
      return { kind: "noupdate", app_id: app.app_id };
    }
  }

  let allowDelta = true;
  if (channel.min_allowed_version) {
    const minVer = parseReleaseVersion(channel.min_allowed_version);
    allowDelta = minVer !== null && compareVersions(clientVer, minVer) >= 0;
  }

  // Exact trimmed string match only: v2 Ed25519 + ML-DSA-87 signatures bind literal source_version.
  const trimmedVer = app.version.trim();
  const deltaPayload =
    app.delta_okay && allowDelta && Object.prototype.hasOwnProperty.call(release.delta_payloads, trimmedVer)
      ? release.delta_payloads[trimmedVer]
      : undefined;
  const payload = deltaPayload ?? release.full_payload;

  return {
    kind: "update",
    directive: {
      app_id: app.app_id,
      target_version: release.version,
      codebase_url: codebaseUrl,
      payload,
      max_days_to_scatter: release.max_days_to_scatter,
      deadline: release.deadline,
    },
  };
}

export function renderOmahaResponse(
  outcomes: OmahaAppOutcome[],
  envelope: SignedCatalogEnvelope,
  catalog: Catalog,
  nowMs: number,
): string {
  const epochMs = Date.UTC(2007, 0, 1, 0, 0, 0);
  const elapsedMs = Math.max(0, nowMs - epochMs);
  const elapsedDays = Math.floor(elapsedMs / 86_400_000);
  const elapsedSeconds = ((Math.floor(nowMs / 1000) % 86_400) + 86_400) % 86_400;
  const freshEpoch = String(catalog.epoch);
  const freshExpires = String(Math.floor(Date.parse(catalog.expires_at) / 1000));
  const profileAttr = envelope.signing_profile
    ? ` OffuttProfile="${escapeXmlAttr(omahaProfileAttr(envelope.signing_profile))}"`
    : "";
  const freshEdAttr = envelope.freshness_signature_ed25519
    ? ` OffuttFreshnessEd25519="${escapeXmlAttr(envelope.freshness_signature_ed25519)}"`
    : "";
  const freshP384Attr = envelope.freshness_signature_p384
    ? ` OffuttFreshnessP384="${escapeXmlAttr(envelope.freshness_signature_p384)}"`
    : "";
  const freshAttrs =
    ` OffuttEpoch="${escapeXmlAttr(freshEpoch)}"` +
    ` OffuttExpires="${escapeXmlAttr(freshExpires)}"` +
    profileAttr +
    freshEdAttr +
    freshP384Attr +
    ` OffuttFreshnessMlDsa87="${escapeXmlAttr(envelope.freshness_signature_ml_dsa_87)}"`;

  const parts: string[] = [
    `<?xml version="1.0" encoding="UTF-8"?>`,
    `<response protocol="3.0" server="offutt">`,
    `<daystart elapsed_days="${elapsedDays}" elapsed_seconds="${elapsedSeconds}"/>`,
  ];

  for (const outcome of outcomes) {
    if (outcome.kind === "unknown") {
      parts.push(`<app appid="${escapeXmlAttr(outcome.app_id)}" status="error-unknownApplication"/>`);
    } else if (outcome.kind === "noupdate") {
      parts.push(
        `<app appid="${escapeXmlAttr(outcome.app_id)}" status="ok">` +
          `<updatecheck status="noupdate"${freshAttrs}/>` +
          `</app>`,
      );
    } else {
      const d = outcome.directive;
      const p = d.payload;
      const fp = `1.${p.sha256_hex}`;
      const deadlineAttr = d.deadline ? ` deadline="${escapeXmlAttr(d.deadline)}"` : "";
      const sigEdAttr = p.payload_signature_ed25519
        ? ` OffuttSignatureEd25519="${escapeXmlAttr(p.payload_signature_ed25519)}"`
        : "";
      const sigP384Attr = p.payload_signature_p384
        ? ` OffuttSignatureP384="${escapeXmlAttr(p.payload_signature_p384)}"`
        : "";
      parts.push(
        `<app appid="${escapeXmlAttr(d.app_id)}" status="ok">` +
          `<updatecheck status="ok"${freshAttrs}>` +
          `<urls><url codebase="${escapeXmlAttr(d.codebase_url)}"/></urls>` +
          `<manifest version="${escapeXmlAttr(d.target_version)}">` +
          `<packages><package name="${escapeXmlAttr(p.filename)}" hash_sha256="${escapeXmlAttr(p.sha256_hex)}" fp="${escapeXmlAttr(fp)}" size="${p.size}" required="true"/></packages>` +
          `<actions><action event="postinstall" ChromeOSVersion="${escapeXmlAttr(d.target_version)}" sha256="${escapeXmlAttr(p.sha256_b64)}" MetadataSize="${p.metadata_size}" MetadataSignatureRsa="${escapeXmlAttr(p.metadata_signature_rsa)}" IsDeltaPayload="${p.is_delta ? "true" : "false"}" MaxDaysToScatter="${d.max_days_to_scatter}" DisablePayloadBackoff="false" OffuttSha512="${escapeXmlAttr(p.sha512_b64)}"${sigEdAttr}${sigP384Attr} OffuttSignatureMlDsa87="${escapeXmlAttr(p.payload_signature_ml_dsa_87)}"${deadlineAttr}/></actions>` +
          `</manifest></updatecheck></app>`,
      );
    }
  }

  parts.push(`</response>`);
  return parts.join("");
}

export function parseByteRange(header: string, totalLen: number): [number, number] | null {
  if (totalLen <= 0) return null;
  const trimmed = header.trim();
  if (trimmed.length < 6 || trimmed.slice(0, 6).toLowerCase() !== "bytes=") return null;
  const spec = trimmed.slice(6);
  if (spec.includes(",")) return null;
  const dashIdx = spec.indexOf("-");
  if (dashIdx === -1) return null;
  const startStr = spec.slice(0, dashIdx).trim();
  const endStr = spec.slice(dashIdx + 1).trim();

  if (startStr === "") {
    if (!/^[0-9]+$/.test(endStr)) return null;
    const suffix = Number(endStr);
    if (!Number.isSafeInteger(suffix) || suffix <= 0) return null;
    const start = Math.max(0, totalLen - suffix);
    return [start, totalLen - 1];
  }
  if (!/^[0-9]+$/.test(startStr)) return null;
  const start = Number(startStr);
  if (!Number.isSafeInteger(start) || start >= totalLen) return null;

  if (endStr === "") {
    return [start, totalLen - 1];
  }
  if (!/^[0-9]+$/.test(endStr)) return null;
  const parsedEnd = Number(endStr);
  if (!Number.isSafeInteger(parsedEnd) || parsedEnd < start) return null;
  return [start, Math.min(parsedEnd, totalLen - 1)];
}
