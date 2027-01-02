import { describe, expect, test } from "bun:test";
import worker from "./index";
import {
  CATALOG_SCHEMA_VERSION,
  parseByteRange,
  parseOmahaRequest,
  validatePayloadFilename,
  type Catalog,
  type SignedCatalogEnvelope,
} from "./omaha";

const APP_ID = "{717A4105-A3D6-46E2-9E41-717A41050001}";

function createMockBucket(objects: Record<string, string>) {
  return {
    async head(key: string) {
      const val = objects[key];
      if (val === undefined) return null;
      return { size: new TextEncoder().encode(val).byteLength };
    },
    async get(key: string, opts?: { range?: { offset: number; length: number } }) {
      const val = objects[key];
      if (val === undefined) return null;
      const bytes = new TextEncoder().encode(val);
      const slice = opts?.range
        ? bytes.slice(opts.range.offset, opts.range.offset + opts.range.length)
        : bytes;
      return {
        size: bytes.byteLength,
        async json() {
          return JSON.parse(val);
        },
        body: new ReadableStream({
          start(controller) {
            controller.enqueue(slice);
            controller.close();
          },
        }),
      };
    },
  } as unknown as R2Bucket;
}

function makeFixture(expired = false): Record<string, string> {
  const now = Date.now();
  const payloadBytes = "0123456789abcdef";
  const catalog: Catalog = {
    schema_version: CATALOG_SCHEMA_VERSION,
    epoch: 4,
    generated_at: new Date(now - 3600_000).toISOString(),
    expires_at: new Date(now + (expired ? -3600_000 : 3600_000)).toISOString(),
    app_id: APP_ID,
    board: "amd64-titanium",
    rsa_public_key_pem: "PEM",
    channels: {
      stable: {
        name: "stable",
        latest_version: "2026.12.28.1",
        min_allowed_version: "2026.12.20.0",
        releases: {
          "2026.12.28.1": {
            version: "2026.12.28.1",
            published_at: new Date(now - 1800_000).toISOString(),
            rollout_percentage: 100,
            max_days_to_scatter: 7,
            deadline: null,
            full_payload: {
              filename: "titaniumos-2026.12.28.1-full.bin",
              size: payloadBytes.length,
              sha256_b64: "AAAA",
              sha256_hex: "00112233",
              sha512_b64: "BBBB",
              sha512_hex: "44556677",
              metadata_size: 128,
              metadata_signature_rsa: "RSASIG",
              payload_signature_ed25519: "EDSIG",
              payload_signature_ml_dsa_87: "PQCSIG",
              is_delta: false,
              source_version: null,
            },
            delta_payloads: {},
            release_notes_url: null,
          },
        },
      },
    },
  };
  const envelope: SignedCatalogEnvelope = {
    catalog_json: JSON.stringify(catalog),
    signature_ed25519: "CAT_ED",
    key_id: "kid1",
    signature_ml_dsa_87: "CAT_PQC",
    pqc_key_id: "pqckid1",
    freshness_signature_ed25519: "FR_ED",
    freshness_signature_ml_dsa_87: "FR_PQC",
  };
  return {
    "catalog.json": JSON.stringify(envelope),
    "payloads/titaniumos-2026.12.28.1-full.bin": payloadBytes,
  };
}

describe("offutt-edge worker", () => {
  test("rejects DTD, nested <app>, and invalid filenames", () => {
    expect(() =>
      parseOmahaRequest(`<!DOCTYPE foo><request protocol="3.0"><app appid="a" version="1"><updatecheck/></app></request>`),
    ).toThrow();
    expect(() =>
      parseOmahaRequest(`<request protocol="3.0"><app appid="a" version="1"><app appid="b" version="1"/></app></request>`),
    ).toThrow();
    expect(validatePayloadFilename("../secret")).not.toBeNull();
    expect(validatePayloadFilename(".hidden")).not.toBeNull();
    expect(validatePayloadFilename("titaniumos-2026.12.28.1-full.bin")).toBeNull();
    expect(parseByteRange("bytes=0-3", 16)).toEqual([0, 3]);
    expect(parseByteRange("bytes=-4", 16)).toEqual([12, 15]);
    expect(parseByteRange("bytes=16-", 16)).toBeNull();
    expect(parseByteRange("bytes=0-1,2-3", 16)).toBeNull();
  });

  test("healthz reports catalog_missing (503), healthy (200), and expired (503)", async () => {
    const missing = await worker.fetch(new Request("https://offutt.ca/healthz"), {
      OFFUTT_BUCKET: createMockBucket({}),
    });
    expect(missing.status).toBe(503);
    expect((await missing.json() as { status: string }).status).toBe("catalog_missing");
    expect(missing.headers.get("strict-transport-security")).toContain("max-age=63072000");
    expect(missing.headers.get("x-frame-options")).toBe("DENY");

    const ok = await worker.fetch(new Request("https://offutt.ca/healthz"), {
      OFFUTT_BUCKET: createMockBucket(makeFixture(false)),
    });
    expect(ok.status).toBe(200);
    expect((await ok.json() as { status: string; epoch: number }).epoch).toBe(4);

    const exp = await worker.fetch(new Request("https://offutt.ca/healthz"), {
      OFFUTT_BUCKET: createMockBucket(makeFixture(true)),
    });
    expect(exp.status).toBe(503);
    expect((await exp.json() as { status: string }).status).toBe("expired");
  });

  test("serves Omaha update directive with exact Offutt attributes and noupdate anti-rollback", async () => {
    const env = { OFFUTT_BUCKET: createMockBucket(makeFixture(false)) };
    const reqXml = `<?xml version="1.0" encoding="UTF-8"?>
<request protocol="3.0"><app appid="${APP_ID}" version="2026.12.28.0" track="stable-channel" board="amd64-titanium" delta_okay="true"><updatecheck/></app></request>`;
    const res = await worker.fetch(
      new Request("https://offutt.ca/service/update2", { method: "POST", body: reqXml }),
      env,
    );
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("application/xml; charset=utf-8");
    const xml = await res.text();
    expect(xml).toContain('codebase="https://offutt.ca/payloads/"');
    expect(xml).toContain('hash_sha256="00112233"');
    expect(xml).toContain('fp="1.00112233"');
    expect(xml).toContain('sha256="AAAA"');
    expect(xml).toContain('OffuttSha512="BBBB"');
    expect(xml).toContain('OffuttSignatureEd25519="EDSIG"');
    expect(xml).toContain('OffuttSignatureMlDsa87="PQCSIG"');
    expect(xml).toContain('OffuttEpoch="4"');
    expect(xml).toContain('OffuttFreshnessEd25519="FR_ED"');
    expect(xml).toContain('OffuttFreshnessMlDsa87="FR_PQC"');

    const newerXml = reqXml.replace("2026.12.28.0", "2026.12.29.0");
    const res2 = await worker.fetch(
      new Request("https://offutt.ca/service/update2", { method: "POST", body: newerXml }),
      env,
    );
    expect(await res2.text()).toContain('status="noupdate"');
  });

  test("streams R2 payloads with Range, ETag, and catalog membership check", async () => {
    const env = { OFFUTT_BUCKET: createMockBucket(makeFixture(false)) };
    const partial = await worker.fetch(
      new Request("https://offutt.ca/payloads/titaniumos-2026.12.28.1-full.bin", {
        headers: { Range: "bytes=2-5" },
      }),
      env,
    );
    expect(partial.status).toBe(206);
    expect(partial.headers.get("content-range")).toBe("bytes 2-5/16");
    expect(partial.headers.get("etag")).toBe('"00112233"');
    expect(await partial.text()).toBe("2345");

    const unlisted = await worker.fetch(
      new Request("https://offutt.ca/payloads/not-in-catalog.bin"),
      env,
    );
    expect(unlisted.status).toBe(404);

    const headFull = await worker.fetch(
      new Request("https://offutt.ca/payloads/titaniumos-2026.12.28.1-full.bin", {
        method: "HEAD",
      }),
      env,
    );
    expect(headFull.status).toBe(200);
    expect(headFull.headers.get("content-length")).toBe("16");
    expect(headFull.headers.get("etag")).toBe('"00112233"');

    const badRange = await worker.fetch(
      new Request("https://offutt.ca/payloads/titaniumos-2026.12.28.1-full.bin", {
        headers: { Range: "bytes=999-1000" },
      }),
      env,
    );
    expect(badRange.status).toBe(416);

    const mismatchedIfRange = await worker.fetch(
      new Request("https://offutt.ca/payloads/titaniumos-2026.12.28.1-full.bin", {
        headers: { "If-Range": '"stale-etag"', Range: "bytes=0-3" },
      }),
      env,
    );
    expect(mismatchedIfRange.status).toBe(200);
    expect(await mismatchedIfRange.text()).toBe("0123456789abcdef");
  });

  test("serves channel and catalog JSON endpoints and handles malformed channel encoding", async () => {
    const env = { OFFUTT_BUCKET: createMockBucket(makeFixture(false)) };

    const channels = await worker.fetch(new Request("https://offutt.ca/api/v1/channels"), env);
    expect(channels.status).toBe(200);
    const channelsJson = (await channels.json()) as { epoch: number; channels: Record<string, { latest_version: string }> };
    expect(channelsJson.epoch).toBe(4);
    expect(channelsJson.channels.stable?.latest_version).toBe("2026.12.28.1");

    const latest = await worker.fetch(new Request("https://offutt.ca/api/v1/channels/stable-channel/latest"), env);
    expect(latest.status).toBe(200);
    const latestJson = (await latest.json()) as { channel: string; codebase_url: string };
    expect(latestJson.channel).toBe("stable");
    expect(latestJson.codebase_url).toBe("https://offutt.ca/payloads/");

    const malformed = await worker.fetch(new Request("https://offutt.ca/api/v1/channels/%ZZ/latest"), env);
    expect(malformed.status).toBe(400);

    const rawCatalog = await worker.fetch(new Request("https://offutt.ca/api/v1/catalog.json"), env);
    expect(rawCatalog.status).toBe(200);
    const rawJson = (await rawCatalog.json()) as SignedCatalogEnvelope;
    expect(rawJson.key_id).toBe("kid1");

    const oversized = await worker.fetch(
      new Request("https://offutt.ca/service/update2", {
        method: "POST",
        body: "x".repeat(70_000),
      }),
      env,
    );
    expect(oversized.status).toBe(413);
  });

  test("serves hybrid_p384_mldsa87 and pure_mldsa87 profiles without emitting Ed25519/undefined", async () => {
    const base = makeFixture(false);
    const catalogJson = base["catalog.json"];
    const payloadBin = base["payloads/titaniumos-2026.12.28.1-full.bin"];
    if (catalogJson === undefined || payloadBin === undefined) {
      throw new Error("missing fixture entries");
    }
    const baseEnv = JSON.parse(catalogJson) as SignedCatalogEnvelope;
    const baseCat = JSON.parse(baseEnv.catalog_json) as Catalog;
    const reqXml = `<?xml version="1.0" encoding="UTF-8"?>
<request protocol="3.0"><app appid="${APP_ID}" version="2026.12.28.0" track="stable-channel" board="amd64-titanium"><updatecheck/></app></request>`;

    // 1. hybrid_p384_mldsa87
    const p384Cat: Catalog = structuredClone(baseCat);
    const p384Release = p384Cat.channels.stable?.releases["2026.12.28.1"];
    if (!p384Release) {
      throw new Error("missing p384 fixture release");
    }
    delete p384Release.full_payload.payload_signature_ed25519;
    p384Release.full_payload.payload_signature_p384 = "P384SIG";
    const p384Env: SignedCatalogEnvelope = {
      catalog_json: JSON.stringify(p384Cat),
      signing_profile: "hybrid_p384_mldsa87",
      signature_p384: "CAT_P384",
      p384_key_id: "p384kid1",
      signature_ml_dsa_87: "CAT_PQC",
      pqc_key_id: "pqckid1",
      freshness_signature_p384: "FR_P384",
      freshness_signature_ml_dsa_87: "FR_PQC",
    };
    const p384Bucket = createMockBucket({
      "catalog.json": JSON.stringify(p384Env),
      "payloads/titaniumos-2026.12.28.1-full.bin": payloadBin,
    });
    const p384Xml = await (
      await worker.fetch(
        new Request("https://offutt.ca/service/update2", { method: "POST", body: reqXml }),
        { OFFUTT_BUCKET: p384Bucket },
      )
    ).text();
    expect(p384Xml).toContain('OffuttProfile="ecdsa-p384+mldsa87"');
    expect(p384Xml).toContain('OffuttFreshnessP384="FR_P384"');
    expect(p384Xml).toContain('OffuttSignatureP384="P384SIG"');
    expect(p384Xml).not.toContain("Ed25519");
    expect(p384Xml).not.toContain("undefined");

    // 2. pure_mldsa87
    const pureCat: Catalog = structuredClone(baseCat);
    const pureRelease = pureCat.channels.stable?.releases["2026.12.28.1"];
    if (!pureRelease) {
      throw new Error("missing pure fixture release");
    }
    delete pureRelease.full_payload.payload_signature_ed25519;
    const pureEnv: SignedCatalogEnvelope = {
      catalog_json: JSON.stringify(pureCat),
      signing_profile: "pure_mldsa87",
      signature_ml_dsa_87: "CAT_PQC",
      pqc_key_id: "pqckid1",
      freshness_signature_ml_dsa_87: "FR_PQC",
    };
    const pureBucket = createMockBucket({
      "catalog.json": JSON.stringify(pureEnv),
      "payloads/titaniumos-2026.12.28.1-full.bin": payloadBin,
    });
    const pureXml = await (
      await worker.fetch(
        new Request("https://offutt.ca/service/update2", { method: "POST", body: reqXml }),
        { OFFUTT_BUCKET: pureBucket },
      )
    ).text();
    expect(pureXml).toContain('OffuttProfile="mldsa87"');
    expect(pureXml).toContain('OffuttFreshnessMlDsa87="FR_PQC"');
    expect(pureXml).toContain('OffuttSignatureMlDsa87="PQCSIG"');
    expect(pureXml).not.toContain("Ed25519");
    expect(pureXml).not.toContain("P384");
    expect(pureXml).not.toContain("undefined");

    const channelsRes = await worker.fetch(
      new Request("https://offutt.ca/api/v1/channels"),
      { OFFUTT_BUCKET: pureBucket },
    );
    const channelsJson = (await channelsRes.json()) as { signing_profile: string; key_id?: string };
    expect(channelsJson.signing_profile).toBe("pure_mldsa87");
    expect(channelsJson.key_id).toBeUndefined();
  });
});
