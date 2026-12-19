/**
 * PCI-DSS PAN Masking & Luhn Checksum Utilities
 * Zero-dependency ES module (Node 18+ & modern browsers).
 */

/**
 * Validates a digit sequence using the standard Luhn (mod 10) algorithm.
 * Accepts strings containing digits (and optional spaces/hyphens).
 * @param {string|number} digits
 * @returns {boolean}
 */
export function luhnCheck(digits) {
  if (digits === null || digits === undefined) return false;
  const clean = String(digits).replace(/[\s-]/g, '');
  if (!/^\d{2,}$/.test(clean)) return false;

  let sum = 0;
  let shouldDouble = false;

  for (let i = clean.length - 1; i >= 0; i -= 1) {
    let digit = clean.charCodeAt(i) - 48;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }

  return sum % 10 === 0;
}

/**
 * Masks a 13-19 digit PAN to PCI-DSS format: first 6 digits + '*' + last 4 digits.
 * Preserves spaces/hyphens if present in the input.
 * Non-PAN inputs (fewer than 13 or more than 19 digits) are returned unchanged.
 * @param {string|number} pan
 * @returns {string}
 */
export function maskPan(pan) {
  if (pan === null || pan === undefined) return '';
  const str = String(pan);
  const digitsOnly = str.replace(/[\s-]/g, '');

  if (!/^\d{13,19}$/.test(digitsOnly)) {
    return str;
  }

  const totalDigits = digitsOnly.length;
  const keepStart = 6;
  const keepEnd = 4;
  let digitIndex = 0;
  let out = '';

  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    if (ch >= '0' && ch <= '9') {
      if (digitIndex < keepStart || digitIndex >= totalDigits - keepEnd) {
        out += ch;
      } else {
        out += '*';
      }
      digitIndex += 1;
    } else {
      out += ch;
    }
  }

  return out;
}

/**
 * Scans arbitrary text, JSON, or logs for Luhn-valid 13-19 digit PAN sequences
 * (contiguous or separated by single spaces/hyphens) and masks them safely
 * while preserving non-PAN numbers such as timestamps, amounts, and IDs.
 * @param {string} text
 * @returns {string}
 */
export function maskSensitiveText(text) {
  if (typeof text !== 'string' || text.length === 0) return text ?? '';

  // Match candidate sequences of digits with optional single space/hyphen separators,
  // not preceded or followed by another digit.
  const candidateRegex = /(?<!\d)(?:\d(?:[\s-]?\d){12,18})(?!\d)/g;

  return text.replace(candidateRegex, (match) => {
    const digitsOnly = match.replace(/[\s-]/g, '');
    if (digitsOnly.length < 13 || digitsOnly.length > 19) {
      return match;
    }
    if (!luhnCheck(digitsOnly)) {
      return match;
    }
    return maskPan(match);
  });
}
