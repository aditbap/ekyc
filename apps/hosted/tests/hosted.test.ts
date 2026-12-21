import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import type { EkycWidgetHandle, EkycWidgetOptions } from "@ekyc/web-sdk";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { bootstrapHostedApp } from "../src/main.js";
import {
  buildCompletionRedirect,
  parseHostedParams,
  scrubSensitiveUrl,
  validateRedirectUrl,
} from "../src/router.js";

const INDEX_HTML = readFileSync(resolve(process.cwd(), "index.html"), "utf8");

function loadShellDom(): void {
  const sanitized = INDEX_HTML.replace(/<link\b[^>]*rel="stylesheet"[^>]*>/gi, "").replace(
    /<script\b[^>]*>[\s\S]*?<\/script>/gi,
    "",
  );
  const parser = new DOMParser();
  const parsed = parser.parseFromString(sanitized, "text/html");
  document.documentElement.lang = parsed.documentElement.lang;
  document.head.innerHTML = parsed.head.innerHTML;
  document.body.innerHTML = parsed.body.innerHTML;
  document.body.removeAttribute("data-ekyc-auto-mount");
}

function createFakeWindow(urlString: string) {
  const current = new URL(urlString);
  const replaceState = vi.fn((_data: unknown, _unused: string, next?: string | URL | null) => {
    if (!next) {
      return;
    }
    const resolved = new URL(String(next), current.origin);
    current.pathname = resolved.pathname;
    current.search = resolved.search;
    current.hash = resolved.hash;
  });
  const assign = vi.fn();

  const fakeWindow = {
    location: {
      get pathname() {
        return current.pathname;
      },
      get search() {
        return current.search;
      },
      get hash() {
        return current.hash;
      },
      get origin() {
        return current.origin;
      },
      get protocol() {
        return current.protocol;
      },
      get hostname() {
        return current.hostname;
      },
      get href() {
        return current.href;
      },
      assign,
    },
    history: {
      replaceState,
    },
    __EKYC_CONFIG__: undefined as { apiBaseUrl?: string } | undefined,
  };

  return {
    windowObj: fakeWindow as unknown as Window,
    replaceState,
    assign,
    current,
  };
}

function createStubWidget(): {
  mountFn: (opts: EkycWidgetOptions) => EkycWidgetHandle;
  getCapturedOptions: () => EkycWidgetOptions | null;
  handle: EkycWidgetHandle;
} {
  let captured: EkycWidgetOptions | null = null;
  const handle: EkycWidgetHandle = {
    getStep: vi.fn(() => "intro" as const),
    setLocale: vi.fn(),
    destroy: vi.fn(),
  };
  const mountFn = vi.fn((opts: EkycWidgetOptions) => {
    captured = opts;
    return handle;
  });
  return {
    mountFn,
    getCapturedOptions: () => captured,
    handle,
  };
}

describe("hosted router", () => {
  it("parses session ID from /s/{id} path and falls back to ?session_id=", () => {
    const fromPath = parseHostedParams({
      pathname: "/s/ses_abc123",
      search: "?session_id=ses_fallback&workflow=ktp_only&locale=en",
      hash: "#token=tok_fragment",
    });
    expect(fromPath.sessionId).toBe("ses_abc123");
    expect(fromPath.workflow).toBe("ktp_only");
    expect(fromPath.locale).toBe("en");

    const fromQuery = parseHostedParams({
      pathname: "/",
      search: "?session_id=ses_query999&api_base_url=https://api.example.com",
      hash: "#token=tok_frag",
    });
    expect(fromQuery.sessionId).toBe("ses_query999");
    expect(fromQuery.workflow).toBe("ktp_selfie");
    expect(fromQuery.locale).toBe("id");
    expect(fromQuery.apiBaseUrl).toBe("https://api.example.com");
  });

  it("prefers #token= fragment over ?token= query parameter", () => {
    const both = parseHostedParams({
      pathname: "/s/ses_123",
      search: "?token=tok_query",
      hash: "#token=tok_fragment&step=1",
    });
    expect(both.sessionToken).toBe("tok_fragment");
    expect(both.tokenSource).toBe("fragment");

    const queryOnly = parseHostedParams({
      pathname: "/s/ses_123",
      search: "?token=tok_query",
      hash: "",
    });
    expect(queryOnly.sessionToken).toBe("tok_query");
    expect(queryOnly.tokenSource).toBe("query");
  });

  it("scrubs token from both #token= and ?token= while preserving other params", () => {
    const { windowObj, replaceState, current } = createFakeWindow(
      "https://verify.example.com/s/ses_123?token=secret_q&workflow=ktp_selfie&locale=en#token=secret_h&view=compact",
    );

    const changed = scrubSensitiveUrl(windowObj);

    expect(changed).toBe(true);
    expect(replaceState).toHaveBeenCalledTimes(1);
    expect(current.pathname).toBe("/s/ses_123");
    expect(current.search).toBe("?workflow=ktp_selfie&locale=en");
    expect(current.hash).toBe("#view=compact");
    expect(current.href).not.toContain("secret_q");
    expect(current.href).not.toContain("secret_h");
  });

  it("preserves plain non-token hash anchors when scrubbing query token", () => {
    const { windowObj, current } = createFakeWindow(
      "https://verify.example.com/s/ses_123?token=secret_q#top",
    );

    const changed = scrubSensitiveUrl(windowObj);
    expect(changed).toBe(true);
    expect(current.search).toBe("");
    expect(current.hash).toBe("#top");
  });

  it("validates redirect URLs strictly", () => {
    expect(validateRedirectUrl("https://app.example.com/callback?from=ekyc")).toBe(
      "https://app.example.com/callback?from=ekyc",
    );
    expect(validateRedirectUrl("http://localhost:3000/done", { allowLocalhost: false })).toBeNull();
    expect(validateRedirectUrl("http://localhost:3000/done", { allowLocalhost: true })).toBe(
      "http://localhost:3000/done",
    );
    expect(validateRedirectUrl("http://127.0.0.1:5173/return", { allowLocalhost: true })).toBe(
      "http://127.0.0.1:5173/return",
    );

    expect(validateRedirectUrl("javascript:alert(1)", { allowLocalhost: true })).toBeNull();
    expect(
      validateRedirectUrl("data:text/html,<script>alert(1)</script>", { allowLocalhost: true }),
    ).toBeNull();
    expect(validateRedirectUrl("vbscript:msgbox(1)", { allowLocalhost: true })).toBeNull();
    expect(validateRedirectUrl("http://evil.com/steal", { allowLocalhost: true })).toBeNull();
    expect(validateRedirectUrl("//evil.com/steal", { allowLocalhost: true })).toBeNull();
    expect(validateRedirectUrl("not-a-url", { allowLocalhost: true })).toBeNull();
  });

  it("appends session_id and status while preserving existing query params and hash", () => {
    const result = buildCompletionRedirect(
      "https://app.example.com/kyc/done?flow=onboarding&ref=42#summary",
      "ses_123",
      "submitted",
    );
    const parsed = new URL(result);
    expect(parsed.origin).toBe("https://app.example.com");
    expect(parsed.pathname).toBe("/kyc/done");
    expect(parsed.searchParams.get("flow")).toBe("onboarding");
    expect(parsed.searchParams.get("ref")).toBe("42");
    expect(parsed.searchParams.get("session_id")).toBe("ses_123");
    expect(parsed.searchParams.get("status")).toBe("submitted");
    expect(parsed.hash).toBe("#summary");
  });
});

describe("hosted app bootstrap", () => {
  beforeEach(() => {
    loadShellDom();
  });

  it("renders error UI when session ID or token is missing", () => {
    const fake = createFakeWindow("https://verify.example.com/");
    const stub = createStubWidget();

    const app = bootstrapHostedApp({
      windowObj: fake.windowObj,
      documentObj: document,
      mountFn: stub.mountFn,
    });

    const errorSection = document.getElementById("hosted-state-error");
    const errorText = document.getElementById("hosted-error-text");
    const mountEl = document.getElementById("ekyc-widget-mount");

    expect(errorSection?.hidden).toBe(false);
    expect(errorText?.textContent).toContain("ID sesi dan token tidak ditemukan");
    expect(mountEl?.hidden).toBe(true);
    expect(stub.mountFn).not.toHaveBeenCalled();

    app.destroy();
  });

  it("blocks unsafe redirect URLs cleanly without calling location.assign", () => {
    const fake = createFakeWindow(
      "https://verify.example.com/s/ses_safe?redirect_url=javascript:alert(1)#token=tok_123",
    );
    const stub = createStubWidget();
    fake.windowObj.__EKYC_CONFIG__ = { apiBaseUrl: "https://api.example.com" };

    const app = bootstrapHostedApp({
      windowObj: fake.windowObj,
      documentObj: document,
      mountFn: stub.mountFn,
    });

    expect(app.getValidatedRedirectUrl()).toBeNull();
    expect(fake.current.href).not.toContain("tok_123");

    const warningEl = document.getElementById("hosted-redirect-warning");
    expect(warningEl?.hidden).toBe(false);

    const opts = stub.getCapturedOptions();
    expect(opts).not.toBeNull();
    expect(opts?.redirectUrl).toBeUndefined();

    opts?.onComplete?.({
      sessionId: "ses_safe",
      status: "submitted",
    });

    expect(fake.assign).not.toHaveBeenCalled();
    expect(document.getElementById("hosted-state-complete")?.hidden).toBe(false);
    expect(document.getElementById("hosted-complete-session-value")?.textContent).toBe("ses_safe");
    expect(document.getElementById("hosted-complete-actions")?.hidden).toBe(true);

    app.destroy();
  });

  it("redirects on completion when redirect_url is valid HTTPS", () => {
    const fake = createFakeWindow(
      "https://verify.example.com/s/ses_ok?redirect_url=https%3A%2F%2Fmerchant.example.com%2Fdone%3Fsource%3Dweb&locale=en#token=tok_xyz",
    );
    const stub = createStubWidget();
    fake.windowObj.__EKYC_CONFIG__ = { apiBaseUrl: "https://api.example.com" };

    const app = bootstrapHostedApp({
      windowObj: fake.windowObj,
      documentObj: document,
      mountFn: stub.mountFn,
    });

    expect(app.getLocale()).toBe("en");
    const opts = stub.getCapturedOptions();
    expect(opts?.locale).toBe("en-US");
    expect(opts?.apiBaseUrl).toBe("https://api.example.com");
    expect(opts?.allowLocaleSwitch).toBe(false);

    opts?.onComplete?.({
      sessionId: "ses_ok",
      status: "submitted",
    });

    expect(fake.assign).toHaveBeenCalledWith(
      "https://merchant.example.com/done?source=web&session_id=ses_ok&status=submitted",
    );
    const returnLink = document.getElementById("hosted-return-link") as HTMLAnchorElement;
    expect(returnLink.href).toBe(
      "https://merchant.example.com/done?source=web&session_id=ses_ok&status=submitted",
    );

    app.destroy();
  });

  it("toggles locale and propagates it to the mounted SDK handle", () => {
    const fake = createFakeWindow("http://localhost:3002/s/ses_loc#token=tok_loc");
    const stub = createStubWidget();
    fake.windowObj.__EKYC_CONFIG__ = { apiBaseUrl: "http://localhost:8080" };

    const app = bootstrapHostedApp({
      windowObj: fake.windowObj,
      documentObj: document,
      mountFn: stub.mountFn,
    });

    expect(document.documentElement.lang).toBe("id");
    const toggleBtn = document.getElementById("hosted-locale-toggle") as HTMLButtonElement;
    toggleBtn.click();

    expect(app.getLocale()).toBe("en");
    expect(document.documentElement.lang).toBe("en");
    expect(stub.handle.setLocale).toHaveBeenCalledWith("en-US");

    app.destroy();
  });
});
