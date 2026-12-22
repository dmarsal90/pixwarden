import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import { Worker } from "node:worker_threads";
import { inspectBinaryIndicators, inspectStructure } from "./inspectors.js";
import { inspectMetadata } from "./metadata-guard.js";
import { sanitizeSvg } from "./svg-guard.js";
import { stripPngExifAndTextMetadata } from "./png-metadata-sanitizer.js";
import { sanitizePngRgba8 } from "./png-raster-sanitizer.js";
import { inspectInstructionMetadata } from "./ai-injection-guard.js";
import { inspectPngRgba8Steganography } from "./steganography-guard.js";
import { PixwardenError, type AiInspectionResult, type BinaryInspectionResult, type CapabilityReport, type ControlResult, type Finding, type ImageFormat, type MetadataInspectionResult, type ResourceLimits, type ScanHints, type ScanIsolationOptions, type ScanOptions, type ScanResult, type SteganographyOptions, type SteganographyResult, type Verdict } from "./types.js";

export { PixwardenError } from "./types.js";
export type { AiInspectionResult, BinaryInspectionResult, CapabilityReport, ControlResult, Evidence, Finding, ImageFormat, MetadataInspectionResult, ResourceLimits, ScanHints, ScanIsolationOptions, ScanOptions, ScanResult, SteganographyOptions, SteganographyResult, Verdict } from "./types.js";
export type { SvgSanitizationResult } from "./svg-guard.js";
export { sanitizeSvg } from "./svg-guard.js";
export { stripPngExifAndTextMetadata } from "./png-metadata-sanitizer.js";
export type { PngMetadataSanitizationResult } from "./png-metadata-sanitizer.js";
export { sanitizePngRgba8 } from "./png-raster-sanitizer.js";
export type { PngRasterSanitizationResult } from "./png-raster-sanitizer.js";

// Replaced textually after tsc by scripts/write-cjs-package.mjs with this build's CommonJS entry path, so the worker never resolves the package by name from process.cwd().
declare const __PIXWARDEN_CJS_ENTRY__: string;
void fileURLToPath;

export const ENGINE_VERSION = "0.1.0";
export const SPEC_VERSION = "0.1.0";

const defaultLimits: ResourceLimits = Object.freeze({
  maxBytes: 10 * 1024 * 1024,
  maxWidth: 40_000,
  maxHeight: 40_000,
  maxPixels: 40_000_000,
  maxFrames: 200,
  maxMetadataBytes: 1024 * 1024
});

const formats: CapabilityReport["formats"] = Object.freeze({
  jpeg: { inspect: true, decode: false, sanitize: false, reason: "Bounded marker and segment structure inspection only; no decoder is bundled." },
  png: { inspect: true, decode: true, sanitize: true, reason: "Only the explicit sanitizer decodes static non-interlaced 8-bit RGBA PNGs up to one million pixels; other profiles are unsupported." },
  gif: { inspect: true, decode: false, sanitize: false, reason: "Block, sub-block and frame structure is inspected; LZW data is not decoded." },
  webp: { inspect: true, decode: false, sanitize: false, reason: "RIFF chunk bounds and selected dimensions/frame metadata are inspected; bitstreams are not decoded." },
  svg: { inspect: true, decode: false, sanitize: true, reason: "Saxes-backed XML profile and static allowlist sanitizer; unsupported active features are removed or reported." },
  unknown: { inspect: false, decode: false, sanitize: false, reason: "No structural profile is available." }
});

const capabilityReport: CapabilityReport = Object.freeze({
  runtime: "node",
  runtimeVersion: process.versions.node,
  engineVersion: ENGINE_VERSION,
  specVersion: SPEC_VERSION,
  formats,
  networkAccess: false,
  optionalAdapters: Object.freeze({}),
  hardLimits: Object.freeze({ inputBytes: true, dimensionsBeforeDecode: true, framesBeforeDecode: true, memory: false, cpu: false, wallTime: false })
});

function mergeLimits(input: Partial<ResourceLimits> | undefined): ResourceLimits {
  if (input !== undefined && (input === null || typeof input !== "object" || Array.isArray(input))) {
    throw new PixwardenError("INVALID_OPTIONS", "Limits must be an object.");
  }
  if (input !== undefined) {
    const allowed = new Set(Object.keys(defaultLimits));
    for (const key of Object.keys(input)) {
      if (!allowed.has(key)) throw new PixwardenError("INVALID_OPTIONS", `Unknown resource limit: ${key}.`);
    }
  }
  const merged = { ...defaultLimits, ...input };
  for (const [key, value] of Object.entries(merged)) {
    if (!Number.isSafeInteger(value) || value <= 0) throw new PixwardenError("INVALID_OPTIONS", `Limit ${key} must be a positive safe integer.`);
    if (value > defaultLimits[key as keyof ResourceLimits]) throw new PixwardenError("INVALID_OPTIONS", `Limit ${key} cannot exceed the built-in maximum.`);
  }
  return merged;
}

function makeControl(status: ControlResult["status"], summary: string): ControlResult {
  return Object.freeze({ status, summary });
}

const extensions: Readonly<Record<string, ImageFormat>> = Object.freeze({ jpg: "jpeg", jpeg: "jpeg", png: "png", gif: "gif", webp: "webp", svg: "svg" });
const mediaTypes: Readonly<Record<string, ImageFormat>> = Object.freeze({
  "image/jpeg": "jpeg", "image/png": "png", "image/gif": "gif", "image/webp": "webp", "image/svg+xml": "svg"
});

function inspectHints(format: ImageFormat, hints: ScanHints | undefined): { control: ControlResult; findings: Finding[] } {
  if (!hints || (hints.filename === undefined && hints.mediaType === undefined)) {
    return { control: makeControl("skipped", "No filename or media-type hints were supplied."), findings: [] };
  }
  let unsupportedHint = false;
  const candidates: ImageFormat[] = [];
  if (hints.filename !== undefined) {
    const basename = hints.filename.split(/[\\/]/).at(-1) ?? "";
    const dot = basename.lastIndexOf(".");
    const extension = dot >= 0 ? basename.slice(dot + 1).toLowerCase() : "";
    const candidate = extensions[extension];
    if (candidate) candidates.push(candidate);
    else unsupportedHint = true;
  }
  if (hints.mediaType !== undefined) {
    const mediaType = hints.mediaType.split(";", 1)[0]!.trim().toLowerCase();
    const candidate = mediaTypes[mediaType];
    if (candidate) candidates.push(candidate);
    else unsupportedHint = true;
  }
  const findings: Finding[] = (format === "unknown" ? [] : [...new Set(candidates)].filter((candidate) => candidate !== format)).map((candidate) => ({
    id: "IMG-010",
    severity: "medium",
    stage: "identify",
    title: "Declared type disagrees with image bytes",
    description: "A recognized filename extension or media type does not match the format detected from the input bytes.",
    status: "suspected",
    controlStatus: "passed",
    evidence: [{ kind: "policy", summary: "Caller-provided type hint differs from byte-derived format." }]
  }));
  if (format === "unknown" || unsupportedHint) {
    return { control: makeControl("unsupported", "One or more type hints or the detected format could not be compared using a supported profile."), findings };
  }
  return { control: makeControl("passed", "Recognized caller hints were compared with the byte-derived format."), findings };
}

function validateHints(hints: ScanHints | undefined): void {
  if (hints === undefined) return;
  if (hints === null || typeof hints !== "object" || Array.isArray(hints)) throw new PixwardenError("INVALID_OPTIONS", "Hints must be an object.");
  for (const key of Object.keys(hints)) {
    if (key !== "filename" && key !== "mediaType") throw new PixwardenError("INVALID_OPTIONS", `Unknown hint option: ${key}.`);
  }
  if (hints.filename === undefined && hints.mediaType === undefined) throw new PixwardenError("INVALID_OPTIONS", "At least one filename or media-type hint is required.");
  if (hints.filename !== undefined && (typeof hints.filename !== "string" || hints.filename.length > 255 || /[\u0000-\u001f\u007f]/.test(hints.filename))) {
    throw new PixwardenError("INVALID_OPTIONS", "Filename hint must be a short string without control characters.");
  }
  if (hints.mediaType !== undefined && (typeof hints.mediaType !== "string" || hints.mediaType.length > 127 || /[\u0000-\u001f\u007f]/.test(hints.mediaType))) {
    throw new PixwardenError("INVALID_OPTIONS", "Media-type hint must be a short string without control characters.");
  }
}

function validateAiInspection(value: ScanOptions["aiInspection"]): void {
  if (value === undefined) return;
  if (value === null || typeof value !== "object" || typeof value.enabled !== "boolean" || typeof value.ocr !== "boolean") {
    throw new PixwardenError("INVALID_OPTIONS", "aiInspection must provide boolean enabled and ocr options.");
  }
  for (const key of Object.keys(value)) {
    if (!["enabled", "ocr", "adapterId"].includes(key)) throw new PixwardenError("INVALID_OPTIONS", `Unknown aiInspection option: ${key}.`);
  }
  if (value.adapterId !== undefined) {
    if (typeof value.adapterId !== "string" || value.adapterId.length < 1 || value.adapterId.length > 128) {
      throw new PixwardenError("INVALID_OPTIONS", "aiInspection.adapterId must be a non-empty string of at most 128 characters.");
    }
    throw new PixwardenError("INVALID_OPTIONS", `AI inspection adapter "${value.adapterId}" is not registered.`);
  }
}

function validateSteganography(value: ScanOptions["steganography"]): void {
  if (value === undefined) return;
  if (value === null || typeof value !== "object" || typeof value.enabled !== "boolean" || !["statistical", "targeted"].includes(value.mode)) {
    throw new PixwardenError("INVALID_OPTIONS", "steganography must provide boolean enabled and a supported mode.");
  }
  for (const key of Object.keys(value)) {
    if (!["enabled", "mode", "maxSamples"].includes(key)) throw new PixwardenError("INVALID_OPTIONS", `Unknown steganography option: ${key}.`);
  }
  if (value.maxSamples !== undefined && (!Number.isSafeInteger(value.maxSamples) || value.maxSamples < 1 || value.maxSamples > 1_000_000)) {
    throw new PixwardenError("INVALID_OPTIONS", "steganography.maxSamples must be an integer from 1 to 1000000.");
  }
}

const scanOptionNames = new Set([
  "structural", "binaryInspection", "metadata", "aiInspection", "steganography", "signal", "hints", "limits",
  "requiredControls", "unsupportedFormat", "incompleteAnalysis"
]);
const knownControls = new Set(["hints", "structural", "metadata", "binary", "decode", "sanitization", "steganography", "aiInspection"]);

function validateScanOptions(options: ScanOptions): void {
  if (options === null || typeof options !== "object" || Array.isArray(options)) {
    throw new PixwardenError("INVALID_OPTIONS", "Scan options must be an object.");
  }
  for (const key of Object.keys(options)) {
    if (!scanOptionNames.has(key)) throw new PixwardenError("INVALID_OPTIONS", `Unknown scan option: ${key}.`);
  }
  for (const key of ["structural", "binaryInspection", "metadata"] as const) {
    if (options[key] !== undefined && typeof options[key] !== "boolean") {
      throw new PixwardenError("INVALID_OPTIONS", `${key} must be a boolean.`);
    }
  }
  validateHints(options.hints);
  validateAiInspection(options.aiInspection);
  validateSteganography(options.steganography);
  mergeLimits(options.limits);
  if (options.requiredControls !== undefined) {
    if (!Array.isArray(options.requiredControls) || options.requiredControls.length === 0) {
      throw new PixwardenError("INVALID_OPTIONS", "requiredControls must be a non-empty array of known control names.");
    }
    const seen = new Set<string>();
    for (const control of options.requiredControls) {
      if (typeof control !== "string" || !knownControls.has(control) || seen.has(control)) {
        throw new PixwardenError("INVALID_OPTIONS", "requiredControls must contain unique known control names.");
      }
      seen.add(control);
    }
  }
  if (options.unsupportedFormat !== undefined && !["review", "reject"].includes(options.unsupportedFormat)) {
    throw new PixwardenError("INVALID_OPTIONS", "unsupportedFormat must be review or reject.");
  }
  if (options.incompleteAnalysis !== undefined && !["review", "reject"].includes(options.incompleteAnalysis)) {
    throw new PixwardenError("INVALID_OPTIONS", "incompleteAnalysis must be review or reject.");
  }
  if (options.signal !== undefined && (options.signal === null || typeof options.signal !== "object"
    || typeof options.signal.aborted !== "boolean" || typeof options.signal.addEventListener !== "function"
    || typeof options.signal.removeEventListener !== "function")) {
    throw new PixwardenError("INVALID_OPTIONS", "signal must be an AbortSignal.");
  }
}

function validateIsolationOptions(isolation: ScanIsolationOptions): void {
  if (isolation === null || typeof isolation !== "object" || Array.isArray(isolation)) {
    throw new PixwardenError("INVALID_OPTIONS", "Isolation options must be an object.");
  }
  for (const key of Object.keys(isolation)) {
    if (!["timeoutMs", "maxOldGenerationSizeMb"].includes(key)) throw new PixwardenError("INVALID_OPTIONS", `Unknown isolation option: ${key}.`);
  }
}

function evaluateVerdict(
  findings: readonly Finding[],
  controls: Readonly<Record<string, ControlResult>>,
  required: readonly string[],
  unsupportedAction: "review" | "reject",
  incompleteAction: "review" | "reject"
): { verdict: Verdict; complete: boolean; compliant: boolean } {
  const incomplete = required.some((id) => controls[id]?.status !== "passed");
  if (findings.some((item) => item.severity === "critical" || item.severity === "high" || item.controlStatus === "failed")) {
    return { verdict: "reject", complete: !incomplete, compliant: false };
  }
  if (incomplete) {
    const hasUnsupported = required.some((id) => ["unsupported", "skipped"].includes(controls[id]?.status ?? "skipped"));
    return { verdict: hasUnsupported ? unsupportedAction : incompleteAction, complete: false, compliant: false };
  }
  if (findings.some((item) => item.status === "suspected" || item.status === "inconclusive")) {
    return { verdict: "review", complete: true, compliant: false };
  }
  return { verdict: "allow", complete: true, compliant: true };
}

/**
 * Inspect untrusted image bytes without decoding or modifying them.
 * `AbortSignal` can cancel before parsing starts. Once synchronous byte parsing
 * begins, this in-process implementation cannot safely interrupt it.
 */
export async function scanImage(input: Uint8Array, options: ScanOptions = {}): Promise<ScanResult> {
  const started = new Date().toISOString();
  if (!(input instanceof Uint8Array)) throw new PixwardenError("INVALID_OPTIONS", "Input must be a Uint8Array or Node.js Buffer.");
  validateScanOptions(options);
  const limits = mergeLimits(options.limits);
  if (input.byteLength > limits.maxBytes) throw new PixwardenError("INPUT_TOO_LARGE", "Input exceeds the configured byte limit.");
  await new Promise<void>((resolve) => setImmediate(resolve));
  if (options.signal?.aborted) throw new PixwardenError("CANCELLED", "Scan was cancelled before inspection started.");
  const snapshot = Uint8Array.from(input);
  return inspectSnapshot(snapshot, options, limits, started);
}

/**
 * Scan bytes in a killable worker. The parent event loop enforces a wall-clock
 * timeout; the worker heap has a V8 old-generation ceiling. This is not an OS
 * process or an RSS limit and does not replace container-level isolation.
 */
export async function scanImageIsolated(
  input: Uint8Array,
  options: ScanOptions = {},
  isolation: ScanIsolationOptions = {}
): Promise<ScanResult> {
  if (!(input instanceof Uint8Array)) throw new PixwardenError("INVALID_OPTIONS", "Input must be a Uint8Array or Node.js Buffer.");
  validateScanOptions(options);
  validateIsolationOptions(isolation);
  const limits = mergeLimits(options.limits);
  if (input.byteLength > limits.maxBytes) throw new PixwardenError("INPUT_TOO_LARGE", "Input exceeds the configured byte limit.");
  const timeoutMs = isolation.timeoutMs ?? 10_000;
  const maxOldGenerationSizeMb = isolation.maxOldGenerationSizeMb ?? 64;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 25 || timeoutMs > 60_000) {
    throw new PixwardenError("INVALID_OPTIONS", "Worker timeout must be an integer from 25 to 60000 milliseconds.");
  }
  if (!Number.isSafeInteger(maxOldGenerationSizeMb) || maxOldGenerationSizeMb < 16 || maxOldGenerationSizeMb > 256) {
    throw new PixwardenError("INVALID_OPTIONS", "Worker old-generation heap limit must be an integer from 16 to 256 MiB.");
  }
  if (options.signal?.aborted) throw new PixwardenError("CANCELLED", "Isolated scan was cancelled before worker startup.");
  const { signal, ...scanOptions } = options;
  const snapshot = Uint8Array.from(input);
  type WorkerMessage =
    | { readonly ok: true; readonly result: ScanResult }
    | { readonly ok: false; readonly code: PixwardenError["code"]; readonly message: string };
  let worker: Worker;
  try {
    const workerSource = `
      const { parentPort, workerData } = require("node:worker_threads");
      const { scanImage, PixwardenError } = require(workerData.entry);
      Promise.resolve().then(() => scanImage(workerData.input, workerData.options)).then(
        (result) => parentPort.postMessage({ ok: true, result }),
        (error) => {
          const code = error instanceof PixwardenError ? error.code : "IO_FAILURE";
          const message = error instanceof Error ? error.message : "Isolated scan failed.";
          parentPort.postMessage({ ok: false, code, message });
        }
      );
    `;
    worker = new Worker(workerSource, {
      eval: true,
      workerData: { input: snapshot, options: scanOptions, entry: __PIXWARDEN_CJS_ENTRY__ },
      transferList: [snapshot.buffer],
      resourceLimits: { maxOldGenerationSizeMb }
    });
  } catch {
    throw new PixwardenError("IO_FAILURE", "Isolated scan worker could not be started.");
  }
  return new Promise<ScanResult>((resolve, reject) => {
    let settled = false;
    const finish = (callback: () => void): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      callback();
    };
    const onAbort = (): void => {
      void worker.terminate();
      finish(() => reject(new PixwardenError("CANCELLED", "Isolated scan was cancelled.")));
    };
    const timer = setTimeout(() => {
      void worker.terminate();
      finish(() => reject(new PixwardenError("LIMIT_EXCEEDED", "Isolated scan exceeded its wall-clock timeout.")));
    }, timeoutMs);
    signal?.addEventListener("abort", onAbort, { once: true });
    if (signal?.aborted) { onAbort(); return; }
    worker.once("message", (message: WorkerMessage) => {
      if (!message || typeof message !== "object" || typeof message.ok !== "boolean") {
        void worker.terminate();
        finish(() => reject(new PixwardenError("IO_FAILURE", "Isolated scan worker returned an invalid response.")));
        return;
      }
      if (!message.ok) {
        void worker.terminate();
        finish(() => reject(new PixwardenError(message.code, message.message)));
        return;
      }
      void worker.terminate();
      const capabilities = Object.freeze({
        ...message.result.capabilities,
        hardLimits: Object.freeze({ ...message.result.capabilities.hardLimits, wallTime: true })
      });
      finish(() => resolve(Object.freeze({ ...message.result, capabilities })));
    });
    worker.once("error", () => finish(() => reject(new PixwardenError("IO_FAILURE", "Isolated scan worker failed."))));
    worker.once("exit", () => finish(() => reject(new PixwardenError("IO_FAILURE", "Isolated scan worker exited before returning a result."))));
  });
}

function inspectSnapshot(snapshot: Uint8Array, options: ScanOptions, limits: ResourceLimits, started: string): ScanResult {
  validateHints(options.hints);
  validateAiInspection(options.aiInspection);
  validateSteganography(options.steganography);
  const structuralEnabled = options.structural ?? true;
  const binaryEnabled = options.binaryInspection ?? true;
  const metadataEnabled = options.metadata ?? true;
  const structural = structuralEnabled ? inspectStructure(snapshot, limits) : undefined;
  const format: ImageFormat = structural?.format ?? "unknown";
  const binaryInspection = binaryEnabled ? inspectBinaryIndicators(snapshot) : undefined;
  const metadataInspection = metadataEnabled ? inspectMetadata(snapshot, format, limits.maxMetadataBytes) : undefined;
  const aiInspection: AiInspectionResult = options.aiInspection?.enabled
    ? inspectInstructionMetadata(structural?.validity === "valid" ? snapshot : new Uint8Array(), format, limits.maxMetadataBytes, options.aiInspection.ocr)
    : { status: "not_requested", dataEgress: "none", signals: [], limitations: ["No OCR or multimodal inspection ran. No text was extracted or sent to a model."] };
  const steganographyOptions: SteganographyOptions = options.steganography ?? { enabled: false, mode: "statistical" };
  const steganographyWithinLimits = structural?.validity === "valid"
    && structural.width !== undefined && structural.height !== undefined
    && structural.width <= limits.maxWidth && structural.height <= limits.maxHeight
    && structural.width <= Math.floor(limits.maxPixels / structural.height);
  const steganography = options.steganography?.enabled
    ? inspectPngRgba8Steganography(steganographyWithinLimits ? snapshot : new Uint8Array(), steganographyOptions)
    : { status: "unsupported" as const, methods: [], limitations: ["Steganography analysis was not requested; pixel channels have not been evaluated."] };
  const findings: Finding[] = [...(structural?.findings ?? [])];
  findings.push(...(metadataInspection?.findings ?? []), ...aiInspection.signals);
  const hintInspection = inspectHints(format, options.hints);
  findings.push(...hintInspection.findings);
  const controls: Record<string, ControlResult> = {
    hints: hintInspection.control,
    structural: structuralEnabled
      ? structural?.validity === "unknown" ? makeControl("unsupported", "No structural profile is available for this format.") : makeControl(structural?.validity === "valid" ? "passed" : "failed", "A bounded format-specific structural profile ran.")
      : makeControl("skipped", "Structural inspection was disabled by the caller."),
    metadata: !metadataEnabled
      ? makeControl("skipped", "Metadata inspection was disabled by the caller.")
      : metadataInspection?.status === "unsupported"
        ? makeControl("unsupported", "No metadata profile is available for this format.")
        : metadataInspection?.status === "error"
          ? makeControl("error", "Metadata inspection encountered an internal error.")
          : makeControl("unsupported", "EXIF TIFF directory bounds and selected privacy-sensitive tag identifiers are checked; values, XMP and text metadata are not parsed."),
    binary: binaryEnabled
      ? binaryInspection?.status !== "unsupported"
        ? makeControl("passed", "Read-only signature indicators were scanned in format-defined metadata/extension regions and container trailers; this is not malware scanning.")
        : makeControl("unsupported", "No bounded binary inspection regions are defined for this format.")
      : makeControl("skipped", "Binary signature inspection was disabled by the caller."),
    decode: makeControl("unsupported", "No image decoder is bundled or invoked."),
    sanitization: format === "svg"
      ? makeControl("skipped", "The SVG sanitizer is available separately and was not invoked by scanImage.")
      : makeControl("unsupported", "No raster sanitizer is invoked by scanImage; the original input is unchanged."),
    steganography: steganography.status === "error"
      ? makeControl("error", "The bounded PNG statistical pass could not complete.")
      : makeControl("unsupported", steganography.status === "inconclusive"
        ? "Descriptive PNG RGBA8 statistics ran, but no calibrated detector is available; this control cannot pass policy."
        : "No applicable calibrated steganography detector is available for this profile."),
    aiInspection: aiInspection.status === "not_requested"
      ? makeControl("skipped", "AI/OCR inspection was not requested.")
      : aiInspection.status === "error"
        ? makeControl("error", "AI metadata inspection could not safely complete.")
      : aiInspection.status === "unsupported" || aiInspection.status === "partial" || options.aiInspection?.ocr
        ? makeControl("unsupported", "Only a bounded PNG metadata text rule set is available; requested OCR or format analysis is unsupported.")
        : makeControl("passed", "Bounded PNG/JPEG text and supported EXIF UserComment rules ran locally; this is advisory and does not inspect pixels.")
  };
  if (binaryInspection) findings.push(...binaryInspection.findings);
  for (const [name, maximum, observed] of [
    ["width", limits.maxWidth, structural?.width],
    ["height", limits.maxHeight, structural?.height],
    ["pixels", limits.maxPixels, structural?.width !== undefined && structural.height !== undefined ? structural.width * structural.height : undefined],
    ["frames", limits.maxFrames, structural?.frameCount]
  ] as const) {
    if (observed !== undefined && observed > maximum) {
      findings.push({ id: name === "frames" ? "DEC-008" : "DEC-007", severity: "high", stage: "resource", title: `${name} limit exceeded`, description: `Observed ${name} exceeds configured maximum.`, status: "confirmed", controlStatus: "failed", evidence: [{ kind: "statistic", summary: `${name}=${observed}; maximum=${maximum}` }] });
    }
  }
  const required = [...(options.requiredControls ?? ["structural"]), ...(options.aiInspection?.enabled ? ["aiInspection"] : []), ...(options.steganography?.enabled ? ["steganography"] : [])];
  const availableControlNames = new Set(Object.keys(controls));
  if (required.length === 0 || required.some((id) => !availableControlNames.has(id))) {
    throw new PixwardenError("INVALID_OPTIONS", "requiredControls must contain known controls and cannot be empty.");
  }
  const evaluation = evaluateVerdict(findings, controls, required, options.unsupportedFormat ?? "review", options.incompleteAnalysis ?? "review");
  const enabledControls = [
    ...(structuralEnabled ? ["structural"] : []),
    ...(binaryEnabled ? ["binary"] : []),
    ...(metadataEnabled ? ["metadata"] : []),
    ...(options.hints ? ["hints"] : []),
    ...(options.aiInspection?.enabled ? ["aiInspection"] : []),
    ...(options.steganography?.enabled ? ["steganography"] : [])
  ];
  const coverageControls = [...new Set([...enabledControls, ...required])];
  const coverage = coverageControls.some((id) => controls[id]?.status === "error")
    ? "incomplete"
    : coverageControls.some((id) => ["unsupported", "skipped"].includes(controls[id]?.status ?? "unsupported"))
      ? "partial"
      : "complete";
  const completed = new Date().toISOString();
  const limitations = [
    "Structural validity is limited to the implemented byte-level profile; it is not proof of safe rendering or decoding.",
    "Metadata inspection validates bounded EXIF TIFF directory structure and reports selected sensitive tag identifiers only; it does not parse metadata values, XMP, or free text, and its control remains incomplete.",
    "A separate restricted PNG RGBA8 decoder/reconstructor exists; scanImage does not invoke it unless the optional steganography statistics are enabled. That pass reports descriptive PNG RGBA8 LSB/transparent-pixel statistics only; it is uncalibrated and cannot detect steganography. There is no general raster decoder, OCR, or model analysis. The SVG sanitizer is also a separate operation and is not invoked by scanImage.",
    "scanImage parsing has no hard CPU, memory, or wall-clock enforcement. scanImageIsolated can enforce a worker wall-clock timeout and V8 old-generation heap ceiling, but not total RSS or OS CPU quotas; use a container or child process for hostile decoders.",
    "Binary signatures are indicators only; they neither prove a complete embedded file nor replace antivirus analysis."
  ];
  return Object.freeze({
    resultVersion: 1,
    scanId: randomUUID(),
    engineVersion: ENGINE_VERSION,
    specVersion: SPEC_VERSION,
    startedAt: started,
    completedAt: completed,
    format,
    validity: structural?.validity ?? "unknown",
    decodability: "not_attempted",
    sanitized: false,
    policyCompliant: evaluation.compliant,
    coverage,
    verdict: evaluation.verdict,
    controls: Object.freeze(controls),
    findings: Object.freeze(findings),
    ...(binaryInspection === undefined ? {} : { binaryInspection }),
    ...(metadataInspection === undefined ? {} : { metadataInspection }),
    steganography: Object.freeze({ ...steganography, methods: Object.freeze(steganography.methods), limitations: Object.freeze(steganography.limitations) }) satisfies SteganographyResult,
    aiInspection: Object.freeze({ ...aiInspection, signals: Object.freeze(aiInspection.signals), limitations: Object.freeze(aiInspection.limitations) }),
    capabilities: capabilityReport,
    limitations: Object.freeze(limitations),
    inputBytes: snapshot.byteLength
  });
}

/**
 * Read an async byte source without accepting more than the configured input cap.
 * Chunks are snapshotted as they arrive; scanning begins only after the bounded
 * input has been assembled. Cancellation interrupts pending `next()` waits and
 * requests iterator cleanup; the source must cooperate to stop its own work.
 */
export async function scanImageStream(source: AsyncIterable<Uint8Array>, options: ScanOptions = {}): Promise<ScanResult> {
  const started = new Date().toISOString();
  if (source === null || typeof source !== "object" || typeof source[Symbol.asyncIterator] !== "function") {
    throw new PixwardenError("INVALID_OPTIONS", "Input source must be an AsyncIterable of Uint8Array chunks.");
  }
  validateScanOptions(options);
  const limits = mergeLimits(options.limits);
  validateHints(options.hints);
  if (options.signal?.aborted) throw new PixwardenError("CANCELLED", "Stream scan was cancelled before reading input.");
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  let iterator: AsyncIterator<Uint8Array>;
  try {
    iterator = source[Symbol.asyncIterator]();
  } catch {
    throw new PixwardenError("IO_FAILURE", "Input stream could not be opened.");
  }
  let iteratorFinished = false;
  let closeRequested = false;
  let rejectAbort!: (reason: unknown) => void;
  const abortPromise = new Promise<never>((_resolve, reject) => { rejectAbort = reject; });
  const closeSource = (): void => {
    if (closeRequested) return;
    closeRequested = true;
    try {
      void Promise.resolve(iterator.return?.()).catch(() => undefined);
    } catch {
      // Cleanup is best-effort; the scan result remains cancellation/limit failure.
    }
  };
  const onAbort = (): void => {
    closeSource();
    rejectAbort(new PixwardenError("CANCELLED", "Stream scan was cancelled while reading input."));
  };
  options.signal?.addEventListener("abort", onAbort, { once: true });
  try {
    while (true) {
      if (options.signal?.aborted) throw new PixwardenError("CANCELLED", "Stream scan was cancelled while reading input.");
      const next = await Promise.race([iterator.next(), abortPromise]);
      if (next.done) { iteratorFinished = true; break; }
      const chunk = next.value;
      if (options.signal?.aborted) throw new PixwardenError("CANCELLED", "Stream scan was cancelled while reading input.");
      if (!(chunk instanceof Uint8Array)) throw new PixwardenError("INVALID_OPTIONS", "Every stream chunk must be a Uint8Array or Node.js Buffer.");
      if (chunk.byteLength > limits.maxBytes - totalBytes) throw new PixwardenError("INPUT_TOO_LARGE", "Stream input exceeds the configured byte limit.");
      totalBytes += chunk.byteLength;
      chunks.push(Uint8Array.from(chunk));
    }
  } catch (error) {
    if (!iteratorFinished) closeSource();
    if (error instanceof PixwardenError) throw error;
    throw new PixwardenError("IO_FAILURE", "Input stream failed while reading.");
  } finally {
    options.signal?.removeEventListener("abort", onAbort);
  }
  if (options.signal?.aborted) throw new PixwardenError("CANCELLED", "Stream scan was cancelled before inspection started.");
  const snapshot = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    snapshot.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return inspectSnapshot(snapshot, options, limits, started);
}

export function getCapabilities(): CapabilityReport {
  return capabilityReport;
}
