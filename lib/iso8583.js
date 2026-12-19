/**
 * ISO 8583-1987 / 1993 ASCII/Hex Message Parser with PCI-DSS Sensitive Field Masking.
 * Zero-dependency ES module (Node 18+ & modern browsers).
 */

import { maskPan } from './panMask.js';

const MTI_VERSIONS = {
  '0': 'ISO 8583:1987',
  '1': 'ISO 8583:1993',
  '2': 'ISO 8583:2003',
  '8': 'National use',
  '9': 'Private use',
};

const MTI_CLASSES = {
  '1': 'Authorization',
  '2': 'Financial',
  '3': 'File Actions',
  '4': 'Reversal / Chargeback',
  '5': 'Reconciliation',
  '6': 'Administrative',
  '7': 'Fee Collection',
  '8': 'Network Management',
  '9': 'Reserved by ISO',
};

const MTI_FUNCTIONS = {
  '0': 'Request',
  '1': 'Request Response',
  '2': 'Advice',
  '3': 'Advice Response',
  '4': 'Notification',
  '5': 'Notification Acknowledgement',
};

const MTI_ORIGINS = {
  '0': 'Acquirer',
  '1': 'Acquirer Repeat',
  '2': 'Issuer',
  '3': 'Issuer Repeat',
  '4': 'Other',
  '5': 'Other Repeat',
};

const RESPONSE_CODES = {
  '00': 'Approved',
  '01': 'Refer to card issuer',
  '03': 'Invalid merchant',
  '04': 'Pick up card',
  '05': 'Do not honor',
  '06': 'Error',
  '12': 'Invalid transaction',
  '13': 'Invalid amount',
  '14': 'Invalid card number',
  '15': 'No such issuer',
  '30': 'Format error',
  '41': 'Lost card, pick up',
  '43': 'Stolen card, pick up',
  '51': 'Insufficient funds',
  '54': 'Expired card',
  '55': 'Incorrect PIN',
  '57': 'Transaction not permitted to cardholder',
  '58': 'Transaction not permitted to terminal',
  '61': 'Exceeds withdrawal amount limit',
  '65': 'Exceeds withdrawal frequency limit',
  '91': 'Issuer unavailable',
  '94': 'Duplicate transmission',
  '96': 'System malfunction',
};

const NETWORK_INFO_CODES = {
  '001': 'Sign-on',
  '002': 'Sign-off',
  '003': 'Target system going down',
  '201': 'Cutover',
  '301': 'Echo test',
};

/**
 * Standard ISO 8583 Data Element Specifications.
 * type: 'FIXED' | 'LLVAR' | 'LLLVAR'
 */
export const ISO8583_FIELDS = {
  2: { name: 'Primary Account Number (PAN)', type: 'LLVAR', maxLength: 19, sensitive: 'pan' },
  3: { name: 'Processing Code', type: 'FIXED', length: 6 },
  4: { name: 'Amount, Transaction', type: 'FIXED', length: 12 },
  5: { name: 'Amount, Settlement', type: 'FIXED', length: 12 },
  6: { name: 'Amount, Cardholder Billing', type: 'FIXED', length: 12 },
  7: { name: 'Transmission Date & Time', type: 'FIXED', length: 10 },
  9: { name: 'Conversion Rate, Settlement', type: 'FIXED', length: 8 },
  10: { name: 'Conversion Rate, Cardholder Billing', type: 'FIXED', length: 8 },
  11: { name: 'System Trace Audit Number (STAN)', type: 'FIXED', length: 6 },
  12: { name: 'Time, Local Transaction', type: 'FIXED', length: 6 },
  13: { name: 'Date, Local Transaction', type: 'FIXED', length: 4 },
  14: { name: 'Date, Expiration', type: 'FIXED', length: 4 },
  15: { name: 'Date, Settlement', type: 'FIXED', length: 4 },
  18: { name: 'Merchant Category Code (MCC)', type: 'FIXED', length: 4 },
  19: { name: 'Acquiring Institution Country Code', type: 'FIXED', length: 3 },
  22: { name: 'POS Entry Mode', type: 'FIXED', length: 3 },
  23: { name: 'Card Sequence Number', type: 'FIXED', length: 3 },
  24: { name: 'Function Code / NII', type: 'FIXED', length: 3 },
  25: { name: 'POS Condition Code', type: 'FIXED', length: 2 },
  26: { name: 'POS Capture Code', type: 'FIXED', length: 2 },
  28: { name: 'Amount, Transaction Fee', type: 'FIXED', length: 9 },
  32: { name: 'Acquiring Institution ID', type: 'LLVAR', maxLength: 11 },
  33: { name: 'Forwarding Institution ID', type: 'LLVAR', maxLength: 11 },
  35: { name: 'Track 2 Data', type: 'LLVAR', maxLength: 37, sensitive: 'track2' },
  37: { name: 'Retrieval Reference Number (RRN)', type: 'FIXED', length: 12 },
  38: { name: 'Authorization ID Response', type: 'FIXED', length: 6 },
  39: { name: 'Response Code', type: 'FIXED', length: 2 },
  41: { name: 'Card Acceptor Terminal ID', type: 'FIXED', length: 8 },
  42: { name: 'Card Acceptor Merchant ID', type: 'FIXED', length: 15 },
  43: { name: 'Card Acceptor Name/Location', type: 'FIXED', length: 40 },
  44: { name: 'Additional Response Data', type: 'LLVAR', maxLength: 25 },
  45: { name: 'Track 1 Data', type: 'LLVAR', maxLength: 76, sensitive: 'track1' },
  48: { name: 'Additional Data - Private', type: 'LLLVAR', maxLength: 999 },
  49: { name: 'Currency Code, Transaction', type: 'FIXED', length: 3 },
  50: { name: 'Currency Code, Settlement', type: 'FIXED', length: 3 },
  51: { name: 'Currency Code, Cardholder Billing', type: 'FIXED', length: 3 },
  52: { name: 'PIN Data', type: 'FIXED', length: 16, sensitive: 'pin' },
  53: { name: 'Security Related Control Info', type: 'FIXED', length: 16 },
  54: { name: 'Additional Amounts', type: 'LLLVAR', maxLength: 120 },
  55: { name: 'EMV ICC System Related Data', type: 'LLLVAR', maxLength: 999 },
  60: { name: 'Reserved National', type: 'LLLVAR', maxLength: 999 },
  61: { name: 'Reserved Private', type: 'LLLVAR', maxLength: 999 },
  62: { name: 'Additional Data (DE 62)', type: 'LLLVAR', maxLength: 999 },
  63: { name: 'Additional Data (DE 63)', type: 'LLLVAR', maxLength: 999 },
  64: { name: 'Message Authentication Code (MAC)', type: 'FIXED', length: 16 },
  70: { name: 'Network Management Info Code', type: 'FIXED', length: 3 },
  90: { name: 'Original Data Elements', type: 'FIXED', length: 42 },
  95: { name: 'Replacement Amounts', type: 'FIXED', length: 42 },
  100: { name: 'Receiving Institution ID', type: 'LLVAR', maxLength: 11 },
  102: { name: 'Account Identification 1', type: 'LLVAR', maxLength: 28 },
  103: { name: 'Account Identification 2', type: 'LLVAR', maxLength: 28 },
  128: { name: 'Message Authentication Code (MAC)', type: 'FIXED', length: 16 },
};

/**
 * Decodes a 4-digit ISO 8583 MTI into human-readable components.
 * @param {string} mti
 */
export function decodeMti(mti) {
  const version = MTI_VERSIONS[mti[0]] ?? 'Unknown version';
  const messageClass = MTI_CLASSES[mti[1]] ?? 'Unknown class';
  const messageFunction = MTI_FUNCTIONS[mti[2]] ?? 'Unknown function';
  const messageOrigin = MTI_ORIGINS[mti[3]] ?? 'Unknown origin';
  const description = `${messageClass} ${messageFunction} (${messageOrigin})`;

  return {
    mti,
    version,
    messageClass,
    messageFunction,
    messageOrigin,
    description,
  };
}

/**
 * Converts a 16-char hex bitmap into an array of active bit numbers.
 * @param {string} hexBitmap
 * @param {number} bitOffset 0 for primary (1-64), 64 for secondary (65-128)
 * @returns {number[]}
 */
function parseHexBitmap(hexBitmap, bitOffset) {
  const activeBits = [];
  for (let i = 0; i < 16; i += 1) {
    const nibble = Number.parseInt(hexBitmap[i], 16);
    for (let b = 0; b < 4; b += 1) {
      if ((nibble & (8 >> b)) !== 0) {
        activeBits.push(bitOffset + i * 4 + b + 1);
      }
    }
  }
  return activeBits;
}

/**
 * Masks sensitive ISO 8583 fields (PAN, Track 2, Track 1, PIN).
 */
function maskSensitiveField(value, sensitiveType) {
  if (sensitiveType === 'pan') {
    return maskPan(value);
  }
  if (sensitiveType === 'pin') {
    return '*'.repeat(value.length);
  }
  if (sensitiveType === 'track2') {
    // Track 2 format: <PAN>=<YYMM><serviceCode><discretionary> (or 'D' separator)
    const sepMatch = value.match(/[=D]/);
    if (sepMatch) {
      const idx = sepMatch.index;
      const panPart = value.slice(0, idx);
      const sep = value[idx];
      const tailLen = value.length - idx - 1;
      return `${maskPan(panPart)}${sep}${'*'.repeat(tailLen)}`;
    }
    return '*'.repeat(value.length);
  }
  if (sensitiveType === 'track1') {
    return '*'.repeat(value.length);
  }
  return value;
}

/**
 * Parses a standard ASCII/Hex ISO 8583 message.
 * @param {string} raw
 * @param {{ maskPanField?: boolean }} [options]
 */
export function parseIso8583(raw, { maskPanField = true } = {}) {
  const warnings = [];
  if (typeof raw !== 'string' || raw.trim().length < 20) {
    throw new Error('ISO 8583 message too short: expected at least 4-digit MTI + 16-char hex primary bitmap');
  }

  const msg = raw.trim();
  const mti = msg.slice(0, 4);
  if (!/^\d{4}$/.test(mti)) {
    throw new Error(`Invalid ISO 8583 MTI "${mti}": expected 4 digits`);
  }

  const primaryBitmap = msg.slice(4, 20).toUpperCase();
  if (!/^[0-9A-F]{16}$/.test(primaryBitmap)) {
    throw new Error(`Invalid Primary Bitmap "${primaryBitmap}": expected 16 hex characters`);
  }

  const primaryBits = parseHexBitmap(primaryBitmap, 0);
  let secondaryBitmap = null;
  let offset = 20;
  let activeBits = [...primaryBits];

  if (primaryBits.includes(1)) {
    if (msg.length < 36) {
      throw new Error('Bit 1 is set but message is too short for 16-char hex Secondary Bitmap');
    }
    secondaryBitmap = msg.slice(20, 36).toUpperCase();
    if (!/^[0-9A-F]{16}$/.test(secondaryBitmap)) {
      throw new Error(`Invalid Secondary Bitmap "${secondaryBitmap}": expected 16 hex characters`);
    }
    const secondaryBits = parseHexBitmap(secondaryBitmap, 64);
    activeBits = [...primaryBits.filter((b) => b !== 1), ...secondaryBits];
    offset = 36;
  }

  const fields = [];
  const fieldsByBit = {};

  for (const bit of activeBits) {
    const spec = ISO8583_FIELDS[bit];
    if (!spec) {
      warnings.push(`Unsupported Data Element DE ${bit} at offset ${offset}; stopped parsing remaining bytes`);
      break;
    }

    let length = 0;
    let rawValue = '';

    if (spec.type === 'FIXED') {
      length = spec.length;
      if (offset + length > msg.length) {
        warnings.push(`Truncated DE ${bit} (${spec.name}): expected ${length} chars, got ${msg.length - offset}`);
        rawValue = msg.slice(offset);
        offset = msg.length;
      } else {
        rawValue = msg.slice(offset, offset + length);
        offset += length;
      }
    } else if (spec.type === 'LLVAR' || spec.type === 'LLLVAR') {
      const prefixLen = spec.type === 'LLVAR' ? 2 : 3;
      if (offset + prefixLen > msg.length) {
        warnings.push(`Truncated length prefix for DE ${bit} (${spec.name}) at offset ${offset}`);
        break;
      }
      const lenStr = msg.slice(offset, offset + prefixLen);
      if (!/^\d+$/.test(lenStr)) {
        warnings.push(`Invalid ${spec.type} length "${lenStr}" for DE ${bit} (${spec.name})`);
        break;
      }
      length = Number.parseInt(lenStr, 10);
      offset += prefixLen;
      if (offset + length > msg.length) {
        warnings.push(`Truncated DE ${bit} (${spec.name}): expected ${length} chars, got ${msg.length - offset}`);
        rawValue = msg.slice(offset);
        offset = msg.length;
      } else {
        rawValue = msg.slice(offset, offset + length);
        offset += length;
      }
    }

    const shouldMask = Boolean(maskPanField && spec.sensitive);
    const value = shouldMask ? maskSensitiveField(rawValue, spec.sensitive) : rawValue;

    let meaning = null;
    if (bit === 39) {
      meaning = RESPONSE_CODES[rawValue] ?? 'Unknown response code';
    } else if (bit === 70) {
      meaning = NETWORK_INFO_CODES[rawValue] ?? 'Network management code';
    }

    const fieldObj = {
      bit,
      name: spec.name,
      format: spec.type,
      length: rawValue.length,
      value,
      masked: shouldMask,
      ...(meaning ? { meaning } : {}),
    };

    fields.push(fieldObj);
    fieldsByBit[bit] = fieldObj;
  }

  const remaining = msg.slice(offset);
  if (remaining.length > 0) {
    warnings.push(`${remaining.length} unparsed trailing character(s)`);
  }

  return {
    mti,
    mtiInfo: decodeMti(mti),
    primaryBitmap,
    secondaryBitmap,
    activeBits,
    fields,
    fieldsByBit,
    warnings,
    remaining,
  };
}
