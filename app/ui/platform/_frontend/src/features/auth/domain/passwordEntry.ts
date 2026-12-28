/** Only public, locally checkable constraints. IAM owns acceptance, including
 * the common-password list and any password history. */
export type PasswordRequirements = {
  minimumLength: number;
  maximumLength: number;
  maximumUTF8Bytes: number;
  requireLowercase: boolean;
  requireUppercase: boolean;
  requireDigit: boolean;
  requireSymbol: boolean;
};

export const productPasswordRequirements: PasswordRequirements = {
  minimumLength: 15, maximumLength: 128, maximumUTF8Bytes: 512,
  requireLowercase: false, requireUppercase: false, requireDigit: false, requireSymbol: false
};

type Check = "length" | "printable" | "lowercase" | "uppercase" | "digit" | "symbol" | "different";

/** Count Unicode code points as IAM does. Never normalize or trim a secret. */
export function checkNewPassword(value: string, rules = productPasswordRequirements, differentFrom?: string) {
  const length = Array.from(value).length;
  const checks: { key: Check; met: boolean }[] = [
    { key: "length", met: length >= rules.minimumLength && length <= rules.maximumLength &&
      new TextEncoder().encode(value).length <= rules.maximumUTF8Bytes },
    { key: "printable", met: length > 0 && !/[\p{Cc}\p{Cs}]/u.test(value) }
  ];
  if (rules.requireLowercase) checks.push({ key: "lowercase", met: /\p{Ll}/u.test(value) });
  if (rules.requireUppercase) checks.push({ key: "uppercase", met: /\p{Lu}/u.test(value) });
  if (rules.requireDigit) checks.push({ key: "digit", met: /\p{Nd}/u.test(value) });
  if (rules.requireSymbol) checks.push({ key: "symbol", met: /[\p{P}\p{S}]/u.test(value) });
  if (differentFrom !== undefined) checks.push({ key: "different", met: length > 0 && value !== differentFrom });
  return { length, checks, valid: checks.every(item => item.met) };
}

export function withinNewPasswordProductBounds(value: string): boolean {
  return checkNewPassword(value).valid;
}
