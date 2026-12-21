import { describe, expect, it } from "vitest";
import { formatProgress, getMessages } from "../src/i18n.js";

function collectStrings(obj: unknown, out: string[] = []): string[] {
  if (typeof obj === "string") {
    out.push(obj);
  } else if (obj && typeof obj === "object") {
    for (const val of Object.values(obj)) {
      collectStrings(val, out);
    }
  }
  return out;
}

describe("i18n", () => {
  it("keeps identical keys for id-ID and en-US with no em dashes or emoji", () => {
    const id = getMessages("id-ID");
    const en = getMessages("en-US");
    expect(Object.keys(id).sort()).toEqual(Object.keys(en).sort());
    expect(Object.keys(id.challengePrompts).sort()).toEqual(
      Object.keys(en.challengePrompts).sort(),
    );
    expect(Object.keys(id.qualityIssues).sort()).toEqual(
      Object.keys(en.qualityIssues).sort(),
    );

    const emojiRe = /\p{Extended_Pictographic}/u;
    for (const locale of ["id-ID", "en-US"] as const) {
      const strings = collectStrings(getMessages(locale));
      expect(strings.length).toBeGreaterThan(20);
      for (const s of strings) {
        expect(s.trim().length, locale).toBeGreaterThan(0);
        expect(s.includes("\u2014"), `${locale}: em dash found in "${s}"`).toBe(false);
        expect(emojiRe.test(s), `${locale}: emoji found in "${s}"`).toBe(false);
      }
    }
  });

  it("formats step progress placeholders", () => {
    expect(formatProgress("Step {current} of {total}", 2, 4)).toBe("Step 2 of 4");
  });
});
