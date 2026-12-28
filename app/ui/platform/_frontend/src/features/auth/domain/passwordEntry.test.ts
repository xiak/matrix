import { describe, expect, it } from "vitest";
import { checkNewPassword, productPasswordRequirements, withinNewPasswordProductBounds } from "./passwordEntry";

describe("new password product bounds", () => {
  it("counts Unicode code points, not UTF-16 units or bytes", () => {
    expect(withinNewPasswordProductBounds("😀".repeat(14))).toBe(false);
    expect(withinNewPasswordProductBounds("😀".repeat(15))).toBe(true);
    expect(withinNewPasswordProductBounds("😀".repeat(128))).toBe(true);
    expect(withinNewPasswordProductBounds("😀".repeat(129))).toBe(false);
  });

  it("keeps spaces and does not require character classes", () => {
    expect(withinNewPasswordProductBounds("  ordinary words  ")).toBe(true);
    expect(withinNewPasswordProductBounds("x".repeat(15))).toBe(true);
    expect(withinNewPasswordProductBounds("x".repeat(14))).toBe(false);
  });
});

describe("account password feedback", () => {
  const policy = { ...productPasswordRequirements, minimumLength: 18, requireUppercase: true, requireLowercase: true,
    requireDigit: true, requireSymbol: true };

  it("mirrors IAM character categories, including non-ASCII digits and symbols", () => {
    const value = "字".repeat(14) + "Αβ٣🔑";
    expect(checkNewPassword(value, policy)).toMatchObject({ valid: true, length: 18 });
    expect(checkNewPassword(value, policy, value).valid).toBe(false);
    expect(checkNewPassword(value, policy, value + " ").valid).toBe(true);
    expect(checkNewPassword("字".repeat(18), policy).checks.filter(check => !check.met).map(check => check.key))
      .toEqual(["lowercase", "uppercase", "digit", "symbol"]);
    expect(checkNewPassword("字".repeat(13) + "Αβ٣!", policy).valid).toBe(false);
  });

  it("rejects invalid Unicode and controls, including pasted values", () => {
    for (const char of ["\t", "\n", "\x7f", "\u0085", "\ud800"]) {
      expect(withinNewPasswordProductBounds("z".repeat(16) + char)).toBe(false);
    }
  });
});
