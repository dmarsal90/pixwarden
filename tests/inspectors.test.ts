import { describe, expect, it } from "vitest";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { sanitizeSvg, stripPngExifAndTextMetadata, scanImage, scanImageIsolated, scanImageStream } from "../src/index.js";

function pngChunk(type: string, payload: number[]): number[] {
  const bytes = [...type].map((char) => char.charCodeAt(0)).concat(payload);
  let crc = 0xffff_ffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ ((crc & 1) ? 0xedb8_8320 : 0);
  }
  crc = (crc ^ 0xffff_ffff) >>> 0;
  const length = payload.length;
  return [length >>> 24, (length >>> 16) & 255, (length >>> 8) & 255, length & 255, ...bytes, crc >>> 24, (crc >>> 16) & 255, (crc >>> 8) & 255, crc & 255];
}

const validPng = new Uint8Array([
  137, 80, 78, 71, 13, 10, 26, 10,
  ...pngChunk("IHDR", [0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0]),
  ...pngChunk("IDAT", [0]),
  ...pngChunk("IEND", [])
]);
const signatureInPixelsPng = new Uint8Array([
  137, 80, 78, 71, 13, 10, 26, 10,
  ...pngChunk("IHDR", [0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0]),
  ...pngChunk("IDAT", [0x4d, 0x5a, 0x50, 0x4b, 0x03, 0x04]),
  ...pngChunk("IEND", [])
]);
const signatureInAncillaryPng = new Uint8Array([
  137, 80, 78, 71, 13, 10, 26, 10,
  ...pngChunk("IHDR", [0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0]),
  ...pngChunk("tEXt", [0x4d, 0x5a]),
  ...pngChunk("IDAT", [0]),
  ...pngChunk("IEND", [])
]);
const signatureInJpegEntropy = new Uint8Array([
  0xff, 0xd8,
  0xff, 0xc0, 0, 8, 8, 0, 1, 0, 1, 1,
  0xff, 0xda, 0, 2,
  0x4d, 0x5a, 0x50, 0x4b, 3, 4,
  0xff, 0xd9,
  0x4d, 0x5a
]);
const signatureInGifRegions = new Uint8Array([
  ...new TextEncoder().encode("GIF89a"), 1, 0, 1, 0, 0, 0, 0,
  0x21, 0xfe, 2, 0x4d, 0x5a, 0,
  0x2c, 0, 0, 0, 0, 1, 0, 1, 0, 0,
  2, 4, 0x50, 0x4b, 3, 4, 0,
  0x3b
]);
const signatureInWebpRegions = new Uint8Array([
  ...new TextEncoder().encode("RIFF"), 23, 0, 0, 0, ...new TextEncoder().encode("WEBP"),
  ...new TextEncoder().encode("EXIF"), 2, 0, 0, 0, 0x4d, 0x5a,
  ...new TextEncoder().encode("VP8 "), 1, 0, 0, 0, 0
]);
const jpegWithGpsExif = new Uint8Array([
  0xff, 0xd8,
  0xff, 0xe1, 0, 40,
  ...new TextEncoder().encode("Exif\0\0"),
  0x49, 0x49, 42, 0, 8, 0, 0, 0,
  1, 0, 0x25, 0x88, 4, 0, 1, 0, 0, 0, 26, 0, 0, 0,
  0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  0xff, 0xc0, 0, 8, 8, 0, 1, 0, 1, 1,
  0xff, 0xda, 0, 2, 0x11, 0xff, 0xd9
]);

describe("scanImage structural core", () => {
  it("strips only PNG EXIF and textual chunks and structurally rechecks output", () => {
    const withText = new Uint8Array([
      ...validPng.subarray(0, 33),
      ...pngChunk("tEXt", [0x41, 0, 0x50, 0x49, 0x49]),
      ...validPng.subarray(33)
    ]);
    const original = Uint8Array.from(withText);
    const result = stripPngExifAndTextMetadata(withText);
    expect(result.removedChunks).toEqual({ tEXt: 1 });
    expect(result.postCheckStatus).toBe("passed");
    expect(withText).toEqual(original);
    expect(new TextDecoder().decode(result.bytes)).not.toContain("PII");
    expect(result.bytes.slice(-12)).toEqual(validPng.slice(-12));
  });

  it("matches the shared corpus metadata-strip transform vector", () => {
    const manifest = JSON.parse(readFileSync(new URL("../spec/corpus/v1/manifest.json", import.meta.url), "utf8"));
    const vector = manifest.vectors.find((item: { id: string }) => item.id === "SAN-PNG-TEXT-STRIP-001");
    expect(vector).toBeDefined();
    const result = stripPngExifAndTextMetadata(Buffer.from(vector.inputHex, "hex"));
    expect(createHash("sha256").update(result.bytes).digest("hex")).toBe(vector.transform.expectedSha256);
    expect(result.removedChunks).toEqual(vector.transform.removedChunks);
    expect(result.postCheckStatus).toBe(vector.transform.postCheckStatus);
  });

  it("refuses malformed PNG input for metadata stripping", () => {
    expect(() => stripPngExifAndTextMetadata(Uint8Array.from(validPng).slice(0, 12))).toThrow();
  });

  it("identifies and validates a structurally complete PNG without decoding it", async () => {
    const result = await scanImage(validPng);
    expect(result.format).toBe("png");
    expect(result.validity).toBe("valid");
    expect(result.decodability).toBe("not_attempted");
    expect(result.verdict).toBe("allow");
  });

  it("keeps coverage partial when requested AI inspection is incomplete", async () => {
    const result = await scanImage(validPng, {
      binaryInspection: false,
      metadata: false,
      aiInspection: { enabled: true, ocr: true }
    });
    expect(result.aiInspection.status).toBe("partial");
    expect(result.controls.aiInspection?.status).toBe("unsupported");
    expect(result.coverage).toBe("partial");
  });

  it("rejects an unregistered AI inspection adapter instead of ignoring it", async () => {
    await expect(scanImage(validPng, {
      aiInspection: { enabled: true, ocr: true, adapterId: "tesseract-local" }
    })).rejects.toMatchObject({ code: "INVALID_OPTIONS" });
  });

  it("does not treat signatures in compressed PNG image data as embedded payloads", async () => {
    const result = await scanImage(signatureInPixelsPng);
    expect(result.findings.some((item) => item.id === "BIN-009")).toBe(false);
    expect(result.binaryInspection).toMatchObject({ status: "passed", bytesScanned: 0, trailingData: false, recursiveInspection: false });
  });

  it("checks PNG ancillary metadata regions for embedded format signatures", async () => {
    const result = await scanImage(signatureInAncillaryPng);
    expect(result.findings.some((item) => item.id === "BIN-009")).toBe(true);
    expect(result.binaryInspection).toMatchObject({ status: "findings", bytesScanned: 2, trailingData: false, recursiveInspection: false });
  });

  it("skips JPEG entropy bytes but inspects bytes after the EOI marker", async () => {
    const result = await scanImage(signatureInJpegEntropy);
    const indicators = result.findings.filter((item) => item.id === "BIN-009");
    expect(indicators).toHaveLength(1);
    expect(indicators[0]?.evidence[0]?.offset).toBe(signatureInJpegEntropy.length - 2);
    expect(result.binaryInspection?.trailingData).toBe(true);
    expect(result.binaryInspection?.bytesScanned).toBeGreaterThan(0);
  });

  it("checks GIF extension blocks while skipping compressed frame blocks", async () => {
    const result = await scanImage(signatureInGifRegions);
    const indicators = result.findings.filter((item) => item.id === "BIN-009");
    expect(indicators).toHaveLength(1);
    expect(indicators[0]?.evidence[0]?.offset).toBe(16);
  });

  it("checks WebP metadata chunks and skips image payload chunks", async () => {
    const result = await scanImage(signatureInWebpRegions);
    const indicators = result.findings.filter((item) => item.id === "BIN-009");
    expect(indicators).toHaveLength(1);
    expect(indicators[0]?.evidence[0]?.offset).toBe(20);
  });

  it("keeps a short WebP EXIF chunk range within its chunk boundary", async () => {
    const malformed = Buffer.from("524946465400000057454250565038200400000000000000455849460100000045786966000049492aecececececececececececececececececececec0008000000010069870400010000001a00000000000000002e2e2f2e2e2f6a617a5f7a657200869207000a0000002c00000000000900000000000000450000d8", "hex");
    const result = await scanImage(malformed);
    expect(result.findings.some((finding) => finding.evidence.some((evidence) => evidence.length !== undefined && evidence.length < 0))).toBe(false);
    for (const finding of result.findings) {
      for (const evidence of finding.evidence) {
        if (evidence.length !== undefined) {
          expect(evidence.offset).toBeDefined();
          expect(evidence.length).toBeGreaterThanOrEqual(0);
          expect(evidence.offset! + evidence.length).toBeLessThanOrEqual(malformed.length);
        }
      }
    }
  });

  it("reports GPS tag presence without extracting EXIF values", async () => {
    const result = await scanImage(jpegWithGpsExif);
    expect(result.validity).toBe("valid");
    expect(result.metadataInspection).toMatchObject({ status: "partial", metadataBytes: 32, entriesInspected: 1 });
    const finding = result.findings.find((item) => item.id === "META-007");
    expect(finding?.description).toContain("GPSInfoIFDPointer");
    expect(finding?.description).not.toContain("latitude");
    expect(finding?.status).toBe("suspected");
    expect(result.verdict).toBe("review");
    expect(result.controls.metadata?.status).toBe("unsupported");
  });

  it("rejects an EXIF IFD pointer that escapes its metadata segment", async () => {
    const malformed = Uint8Array.from(jpegWithGpsExif);
    malformed.set([0xff, 0xff, 0xff, 0xff], 30);
    const result = await scanImage(malformed);
    expect(result.findings.some((item) => item.id === "META-001" && item.controlStatus === "failed")).toBe(true);
    expect(result.verdict).toBe("reject");
  });

  it("rejects a PNG chunk whose declared size exceeds the input", async () => {
    const malformed = new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 50, 73, 72, 68, 82, 0, 0, 0, 0]);
    const result = await scanImage(malformed);
    expect(result.validity).toBe("invalid");
    expect(result.verdict).toBe("reject");
    expect(result.findings.some((finding) => finding.id === "IMG-004")).toBe(true);
  });

  it("reports unsupported formats as incomplete and review by default", async () => {
    const result = await scanImage(new Uint8Array([1, 2, 3]));
    expect(result.verdict).toBe("review");
    expect(result.coverage).toBe("partial");
    expect(result.controls.structural?.status).toBe("unsupported");
    expect(result.binaryInspection?.status).toBe("unsupported");
  });

  it("parses the RIFF length in a WebP container as little-endian", async () => {
    const webp = new Uint8Array([82, 73, 70, 70, 16, 0, 0, 0, 87, 69, 66, 80, 86, 80, 56, 32, 4, 0, 0, 0, 0, 0, 0, 0]);
    const result = await scanImage(webp);
    expect(result.format).toBe("webp");
    expect(result.validity).toBe("valid");
  });

  it("enforces the byte limit before structural processing", async () => {
    await expect(scanImage(new Uint8Array(9), { limits: { maxBytes: 8 } })).rejects.toMatchObject({ code: "INPUT_TOO_LARGE" });
  });

  it("rejects unknown, mistyped, and invalid policy options before scanning", async () => {
    await expect(scanImage(validPng, { metadata: "false" as never })).rejects.toMatchObject({ code: "INVALID_OPTIONS" });
    await expect(scanImage(validPng, { limits: { maxBytes: 1024, maxPayloads: 3 } as never })).rejects.toMatchObject({ code: "INVALID_OPTIONS" });
    await expect(scanImage(validPng, { incompleteAnalysis: "allow" as never })).rejects.toMatchObject({ code: "INVALID_OPTIONS" });
    await expect(scanImage(validPng, { surprise: true } as never)).rejects.toMatchObject({ code: "INVALID_OPTIONS" });
    await expect(scanImage(validPng, { hints: { filename: "photo.png", trusted: true } as never })).rejects.toMatchObject({ code: "INVALID_OPTIONS" });
    await expect(scanImage(validPng, { hints: [] as never })).rejects.toMatchObject({ code: "INVALID_OPTIONS" });
  });

  it("validates stream options before pulling from the source", async () => {
    let read = false;
    const source = (async function* () { read = true; yield validPng; })();
    await expect(scanImageStream(source, { requiredControls: ["structural", "structural"] })).rejects.toMatchObject({ code: "INVALID_OPTIONS" });
    expect(read).toBe(false);
  });

  it("rejects unknown worker options before starting a worker", async () => {
    await expect(scanImageIsolated(validPng, {}, { timeoutMs: 100, heap: 64 } as never)).rejects.toMatchObject({ code: "INVALID_OPTIONS" });
  });

  it("does not claim complete policy compliance when a required control was skipped", async () => {
    const result = await scanImage(validPng, { binaryInspection: false, requiredControls: ["structural", "binary"] });
    expect(result.policyCompliant).toBe(false);
    expect(result.verdict).toBe("review");
  });

  it("does not report complete coverage when every inspection is disabled", async () => {
    const result = await scanImage(validPng, {
      structural: false,
      binaryInspection: false,
      metadata: false,
      requiredControls: ["structural"]
    });
    expect(result.controls.structural?.status).toBe("skipped");
    expect(result.coverage).toBe("partial");
    expect(result.policyCompliant).toBe(false);
  });

  it("returns review when a requested metadata control is not implemented", async () => {
    const result = await scanImage(validPng, { requiredControls: ["structural", "metadata"] });
    expect(result.controls.metadata?.status).toBe("unsupported");
    expect(result.verdict).toBe("review");
  });

  it("returns review when required steganography analysis is unsupported", async () => {
    const result = await scanImage(validPng, { requiredControls: ["structural", "steganography"] });
    expect(result.steganography.status).toBe("unsupported");
    expect(result.controls.steganography?.status).toBe("unsupported");
    expect(result.verdict).toBe("review");
  });

  it("does not claim an OCR request passed when no OCR adapter exists", async () => {
    const result = await scanImage(validPng, { aiInspection: { enabled: true, ocr: true } });
    expect(result.aiInspection.status).toBe("partial");
    expect(result.controls.aiInspection?.status).toBe("unsupported");
    expect(result.verdict).toBe("review");
  });

  it("rejects zero-sized steganography sampling options", async () => {
    await expect(scanImage(validPng, { steganography: { enabled: true, mode: "statistical", maxSamples: 0 } })).rejects.toMatchObject({ code: "INVALID_OPTIONS" });
  });

  it("can cancel before synchronous inspection begins", async () => {
    const controller = new AbortController();
    const pending = scanImage(validPng, { signal: controller.signal });
    controller.abort();
    await expect(pending).rejects.toMatchObject({ code: "CANCELLED" });
  });

  it("scans bounded async byte chunks and snapshots them as they arrive", async () => {
    const source = (async function* () {
      const first = validPng.slice(0, 8);
      yield first;
      first.fill(0);
      yield validPng.slice(8);
    })();
    const result = await scanImageStream(source);
    expect(result.format).toBe("png");
    expect(result.validity).toBe("valid");
  });

  it("stops reading a stream as soon as the byte cap is exceeded", async () => {
    let yielded = 0;
    const source = (async function* () {
      yielded++;
      yield new Uint8Array(5);
      yielded++;
      yield new Uint8Array(4);
      yielded++;
      yield new Uint8Array(1);
    })();
    await expect(scanImageStream(source, { limits: { maxBytes: 8 } })).rejects.toMatchObject({ code: "INPUT_TOO_LARGE" });
    expect(yielded).toBe(2);
  });

  it("aborts a stream blocked in next and requests iterator cleanup", async () => {
    let closed = false;
    const source: AsyncIterable<Uint8Array> = {
      [Symbol.asyncIterator]() {
        return {
          next: () => new Promise<IteratorResult<Uint8Array>>(() => undefined),
          return: async () => {
            closed = true;
            return { done: true, value: undefined };
          }
        };
      }
    };
    const controller = new AbortController();
    const pending = scanImageStream(source, { signal: controller.signal });
    controller.abort();
    await expect(pending).rejects.toMatchObject({ code: "CANCELLED" });
    expect(closed).toBe(true);
  });

  it("normalizes stream read failures without exposing source error details", async () => {
    const source: AsyncIterable<Uint8Array> = {
      [Symbol.asyncIterator]() {
        return { next: () => Promise.reject(new Error("private stream detail")) };
      }
    };
    await expect(scanImageStream(source)).rejects.toMatchObject({ code: "IO_FAILURE", message: "Input stream failed while reading." });
  });

  it("inspects SVG through the XML profile and reports active markup", async () => {
    const svg = new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"><script>marker</script><rect width="8" onclick="marker"/></svg>');
    const result = await scanImage(svg);
    expect(result.format).toBe("svg");
    expect(result.validity).toBe("valid");
    expect(result.findings.map((finding) => finding.id)).toContain("SVG-001");
    expect(result.findings.map((finding) => finding.id)).toContain("SVG-002");
    expect(result.verdict).toBe("reject");
  });

  it("sanitizes SVG to a re-checked static allowlist output", () => {
    const svg = new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"><rect width="8" fill="red" onclick="marker"/><script>marker</script></svg>');
    const result = sanitizeSvg(svg);
    const output = new TextDecoder().decode(result.bytes);
    expect(output).toContain("<rect width=\"8\" fill=\"red\">");
    expect(output).not.toContain("onclick");
    expect(output).not.toContain("script");
    expect(result.postCheckStatus).toBe("passed");
    expect(result.removedAttributes).toBe(1);
  });

  it("keeps tab and newline characters in attribute values stable across the post-check", () => {
    const svg = new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"><rect fill="u&#9;1 l(x" stroke="u/**/rl(https://example.invalid/o.svg)"/><rect fill="a&#10;b"/></svg>');
    const result = sanitizeSvg(svg);
    const output = new TextDecoder().decode(result.bytes);
    expect(output).toContain('fill="u&#9;1 l(x"');
    expect(output).toContain('fill="a&#10;b"');
    expect(result.postCheckStatus).toBe("passed");
  });

  it("ignores a JPEG APP1 segment too short to hold the Exif header", async () => {
    // Declared APP1 payload is 4 bytes ("Exif"); the NULs that follow belong to the next bytes of the file.
    const jpeg = new Uint8Array([0xff, 0xd8, 0xff, 0xe1, 0x00, 0x06, 0x45, 0x78, 0x69, 0x66, 0x00, 0x00, 0x49, 0x49, 0x2a, 0x00, 0xff, 0xd9]);
    const report = await scanImage(jpeg);
    for (const finding of report.findings) {
      for (const evidence of finding.evidence) {
        if (evidence.length !== undefined) {
          expect(evidence.length).toBeGreaterThanOrEqual(0);
          expect((evidence.offset ?? 0) + evidence.length).toBeLessThanOrEqual(jpeg.byteLength);
        }
      }
    }
  });

  it("rejects SVG DTDs before accepting a sanitized result", () => {
    const svg = new TextEncoder().encode('<!DOCTYPE svg SYSTEM "file:///not-read"><svg xmlns="http://www.w3.org/2000/svg"/>');
    let caught: unknown;
    try {
      sanitizeSvg(svg);
    } catch (error) {
      caught = error;
    }
    expect(caught).toMatchObject({ code: "MALFORMED_INPUT" });
  });

  it("allows DTD-like words in comments and CDATA while escaping the text", () => {
    const svg = new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"><!-- <!DOCTYPE placeholder> --><text><![CDATA[<!ENTITY inert>]]></text></svg>');
    const result = sanitizeSvg(svg);

    expect(new TextDecoder().decode(result.bytes)).toBe('<svg xmlns="http://www.w3.org/2000/svg"><text>&lt;!ENTITY inert&gt;</text></svg>');
    expect(result.postCheckStatus).toBe("passed");
  });

  it("removes CSS-escaped URL-like values from SVG paint attributes", () => {
    const svg = new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"><rect fill="u&#92;72 l(https://example.invalid/payload.svg)" stroke="u/**/rl(https://example.invalid/other.svg)"/></svg>');
    const result = sanitizeSvg(svg);
    const output = new TextDecoder().decode(result.bytes);

    expect(output).toBe('<svg xmlns="http://www.w3.org/2000/svg"><rect></rect></svg>');
    expect(output).not.toContain("example.invalid");
    expect(result.removedAttributes).toBe(2);
  });

  it("compares optional filename and MIME hints against byte-derived format without retaining them", async () => {
    const result = await scanImage(validPng, { hints: { filename: "/private/uploads/photo.jpg", mediaType: "image/jpeg" } });
    expect(result.findings.filter((finding) => finding.id === "IMG-010")).toHaveLength(1);
    expect(result.verdict).toBe("review");
    expect(JSON.stringify(result)).not.toContain("/private/uploads");
    expect(JSON.stringify(result)).not.toContain("photo.jpg");
  });

  it("passes recognized matching type hints", async () => {
    const result = await scanImage(validPng, { hints: { filename: "photo.PNG", mediaType: "image/png; charset=binary" } });
    expect(result.controls.hints?.status).toBe("passed");
    expect(result.findings.some((finding) => finding.id === "IMG-010")).toBe(false);
  });

  it("reports unknown type hints as unsupported when the policy requires comparison", async () => {
    const result = await scanImage(validPng, { hints: { filename: "photo.custom" }, requiredControls: ["structural", "hints"] });
    expect(result.controls.hints?.status).toBe("unsupported");
    expect(result.verdict).toBe("review");
  });
});
