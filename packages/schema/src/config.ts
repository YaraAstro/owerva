import { z } from "zod";
import { JourneyDefinition } from "./journey.js";

export const SCHEMA_VERSION = 1 as const;

export const BrowserName = z.enum(["chromium", "firefox", "webkit"]);
export type BrowserName = z.infer<typeof BrowserName>;

export const AuditorName = z.enum([
  "navigation",
  "responsive",
  "security",
  "discoverability",
  "technical-seo",
  "compatibility",
  "experience",
  "visual",
  "reliability",
  "privacy",
  "http",
  "accessibility",
  "performance",
]);
export type AuditorName = z.infer<typeof AuditorName>;

export const AuditMode = z.enum(["fixture", "local", "staging", "production"]);
export type AuditMode = z.infer<typeof AuditMode>;

export const AuditProfile = z.enum(["fixture", "quick", "standard", "deep"]);
export type AuditProfile = z.infer<typeof AuditProfile>;

export const ScreenshotMode = z.enum(["never", "on-failure", "always"]);
export type ScreenshotMode = z.infer<typeof ScreenshotMode>;

export const Viewport = z
  .object({
    width: z.number().int().min(1).max(10_000),
    height: z.number().int().min(1).max(10_000),
  })
  .strict();
export type Viewport = z.infer<typeof Viewport>;

export const Environment = z
  .object({
    browser: BrowserName,
    viewport: Viewport,
  })
  .strict();
export type Environment = z.infer<typeof Environment>;

const HttpUrl = z
  .string()
  .url()
  .refine(
    (value) => {
      try {
        const parsed = new URL(value);
        return parsed.protocol === "http:" || parsed.protocol === "https:";
      } catch {
        return false;
      }
    },
    { message: "URL must use http or https scheme" },
  );

export const OriginUrl = z
  .string()
  .url()
  .refine(
    (value) => {
      try {
        const parsed = new URL(value);
        return (
          (parsed.protocol === "http:" || parsed.protocol === "https:") &&
          parsed.origin === value
        );
      } catch {
        return false;
      }
    },
    {
      message:
        "Allowed origin must be an http/https origin without path or query",
    },
  );

export const PathPrefix = z.string().min(1).startsWith("/");

export const TargetConfig = z
  .object({
    baseUrl: HttpUrl,
    allowedPaths: z.array(PathPrefix).min(1).optional(),
    routes: z.array(PathPrefix).max(100).optional(),
    includeSitemap: z.boolean().optional(),
  })
  .strict();
export type TargetConfig = z.infer<typeof TargetConfig>;

export const ScopeConfig = z
  .object({
    mode: AuditMode,
    allowedOrigins: z.array(OriginUrl).min(1),
    allowedPaths: z.array(PathPrefix).min(1).optional(),
    maxPages: z.number().int().min(1).max(10_000),
    maxDepth: z.number().int().min(0).max(100),
    maxRequests: z.number().int().min(1).max(100_000),
    maxDurationMs: z.number().int().min(1).max(86_400_000),
    maxBytes: z.number().int().min(1).max(1_073_741_824),
  })
  .strict();
export type ScopeConfig = z.infer<typeof ScopeConfig>;

export const EvidenceConfig = z
  .object({
    screenshots: ScreenshotMode,
    traces: ScreenshotMode.optional(),
    domSnapshot: z.boolean().optional(),
    har: z.boolean().optional(),
  })
  .strict();
export type EvidenceConfig = z.infer<typeof EvidenceConfig>;

export const AuditConfig = z
  .object({
    version: z.literal(SCHEMA_VERSION),
    profile: AuditProfile,
    target: TargetConfig,
    scope: ScopeConfig,
    browsers: z.array(BrowserName).min(1),
    viewports: z.array(Viewport).min(1),
    auditors: z.array(AuditorName).min(1),
    journeys: z.array(JourneyDefinition).max(3).optional(),
    evidence: EvidenceConfig,
  })
  .strict();
export type AuditConfig = z.infer<typeof AuditConfig>;
