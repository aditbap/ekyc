import type { Locale, Workflow } from "@ekyc/web-sdk";

export type HostedLocale = "id" | "en";

export interface LocationLike {
  pathname: string;
  search: string;
  hash: string;
  origin?: string;
  protocol?: string;
  hostname?: string;
}

export interface HistoryLike {
  replaceState(data: unknown, unused: string, url?: string | URL | null): void;
}

export interface WindowLike {
  location: LocationLike;
  history: HistoryLike;
}

export interface HostedParams {
  sessionId: string | null;
  sessionToken: string | null;
  tokenSource: "fragment" | "query" | null;
  redirectUrlRaw: string | null;
  workflow: Workflow;
  locale: HostedLocale;
  apiBaseUrl: string | null;
}

export interface ValidateRedirectOptions {
  allowLocalhost?: boolean;
}

const SESSION_PATH_PATTERN = /^\/s\/([^/?#]+)\/?$/;
const VALID_WORKFLOWS = new Set<Workflow>(["ktp_selfie", "ktp_only", "selfie_only"]);
const LOCALHOST_HOSTNAMES = new Set(["localhost", "127.0.0.1", "[::1]"]);

function normalizeNonEmpty(value: string | null | undefined): string | null {
  if (!value) {
    return null;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function safeDecodeSegment(value: string): string | null {
  try {
    return normalizeNonEmpty(decodeURIComponent(value));
  } catch {
    return null;
  }
}

function parseWorkflow(raw: string | null): Workflow {
  const normalized = normalizeNonEmpty(raw);
  if (normalized && VALID_WORKFLOWS.has(normalized as Workflow)) {
    return normalized as Workflow;
  }
  return "ktp_selfie";
}

export function parseHostedLocale(raw: string | null | undefined): HostedLocale {
  const normalized = normalizeNonEmpty(raw)?.toLowerCase();
  if (normalized === "en" || normalized === "en-us") {
    return "en";
  }
  return "id";
}

export function toSdkLocale(locale: HostedLocale): Locale {
  return locale === "en" ? "en-US" : "id-ID";
}

export function isLocalhostLocation(locationLike: LocationLike): boolean {
  if (locationLike.hostname && LOCALHOST_HOSTNAMES.has(locationLike.hostname.toLowerCase())) {
    return true;
  }
  if (locationLike.origin) {
    try {
      const parsed = new URL(locationLike.origin);
      return LOCALHOST_HOSTNAMES.has(parsed.hostname.toLowerCase());
    } catch {
      return false;
    }
  }
  return false;
}

export function parseHostedParams(locationLike: LocationLike): HostedParams {
  const searchParams = new URLSearchParams(
    locationLike.search.startsWith("?") ? locationLike.search.slice(1) : locationLike.search,
  );
  const hashString = locationLike.hash.startsWith("#")
    ? locationLike.hash.slice(1)
    : locationLike.hash;
  const hashParams = new URLSearchParams(hashString);

  let sessionId: string | null = null;
  const pathMatch = SESSION_PATH_PATTERN.exec(locationLike.pathname);
  if (pathMatch?.[1]) {
    sessionId = safeDecodeSegment(pathMatch[1]);
  }
  if (!sessionId) {
    sessionId = normalizeNonEmpty(searchParams.get("session_id"));
  }

  const fragmentToken = normalizeNonEmpty(hashParams.get("token"));
  const queryToken = normalizeNonEmpty(searchParams.get("token"));
  const sessionToken = fragmentToken ?? queryToken;
  const tokenSource = fragmentToken ? "fragment" : queryToken ? "query" : null;

  const redirectUrlRaw = normalizeNonEmpty(
    searchParams.get("redirect_url") ?? searchParams.get("redirectUrl"),
  );
  const workflow = parseWorkflow(searchParams.get("workflow"));
  const locale = parseHostedLocale(searchParams.get("locale"));
  const apiBaseUrl = normalizeNonEmpty(
    searchParams.get("api_base_url") ?? searchParams.get("apiBaseUrl"),
  );

  return {
    sessionId,
    sessionToken,
    tokenSource,
    redirectUrlRaw,
    workflow,
    locale,
    apiBaseUrl,
  };
}

export function validateRedirectUrl(
  raw: string,
  options: ValidateRedirectOptions = {},
): string | null {
  const trimmed = normalizeNonEmpty(raw);
  if (!trimmed) {
    return null;
  }
  if (trimmed.startsWith("//")) {
    return null;
  }
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) {
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }

  if (parsed.username || parsed.password) {
    return null;
  }

  if (parsed.protocol === "https:") {
    return parsed.toString();
  }

  if (
    parsed.protocol === "http:" &&
    options.allowLocalhost === true &&
    LOCALHOST_HOSTNAMES.has(parsed.hostname.toLowerCase())
  ) {
    return parsed.toString();
  }

  return null;
}

export function buildCompletionRedirect(
  validatedUrl: string,
  sessionId: string,
  status: string,
): string {
  const url = new URL(validatedUrl);
  url.searchParams.set("session_id", sessionId);
  url.searchParams.set("status", status);
  return url.toString();
}

export function scrubSensitiveUrl(windowLike: WindowLike): boolean {
  const { pathname, search, hash } = windowLike.location;

  const searchParams = new URLSearchParams(search.startsWith("?") ? search.slice(1) : search);
  const hadQueryToken = searchParams.has("token");
  if (hadQueryToken) {
    searchParams.delete("token");
  }

  const rawHash = hash.startsWith("#") ? hash.slice(1) : hash;
  const hashParams = new URLSearchParams(rawHash);
  const hadHashToken = hashParams.has("token");
  if (hadHashToken) {
    hashParams.delete("token");
  }

  if (!hadQueryToken && !hadHashToken) {
    return false;
  }

  const nextQuery = hadQueryToken
    ? (() => {
        const serialized = searchParams.toString();
        return serialized ? `?${serialized}` : "";
      })()
    : search;
  const nextHash = hadHashToken
    ? (() => {
        const serialized = hashParams.toString();
        return serialized ? `#${serialized}` : "";
      })()
    : hash;
  const nextUrl = `${pathname}${nextQuery}${nextHash}`;

  windowLike.history.replaceState(null, "", nextUrl);
  return true;
}
