/**
 * EMVCo Merchant-Presented Mode (MPM) QR Code TLV Parser, Validator & Builder.
 * Supports VietQR/NAPAS, PromptPay, Pix, PayNow, and standard EMVCo nested templates.
 * Zero-dependency ES module (Node 18+ & modern browsers).
 */

const textEncoder = new TextEncoder();

const ROOT_TAG_NAMES = {
  '00': 'Payload Format Indicator',
  '01': 'Point of Initiation Method',
  '52': 'Merchant Category Code',
  '53': 'Transaction Currency',
  '54': 'Transaction Amount',
  '55': 'Tip or Convenience Indicator',
  '56': 'Value of Convenience Fee Fixed',
  '57': 'Value of Convenience Fee Percentage',
  '58': 'Country Code',
  '59': 'Merchant Name',
  '60': 'Merchant City',
  '61': 'Postal Code',
  '62': 'Additional Data Field Template',
  '63': 'CRC',
  '64': 'Merchant Information - Language Template',
};

const ADDITIONAL_DATA_TAG_NAMES = {
  '01': 'Bill Number',
  '02': 'Mobile Number',
  '03': 'Store Label',
  '04': 'Loyalty Number',
  '05': 'Reference Label',
  '06': 'Customer Label',
  '07': 'Terminal Label',
  '08': 'Purpose of Transaction',
  '09': 'Additional Consumer Data Request',
  '10': 'Merchant Tax ID',
  '11': 'Merchant Channel',
};

const LANGUAGE_TEMPLATE_TAG_NAMES = {
  '00': 'Language Preference',
  '01': 'Merchant Name - Alternate Language',
  '02': 'Merchant City - Alternate Language',
};

const KNOWN_SCHEMES = [
  {
    guid: 'A000000727',
    name: 'VietQR / NAPAS',
    subTags: {
      '00': 'Globally Unique Identifier',
      '01': 'Beneficiary / Acquirer Template',
      '02': 'Service Code',
    },
    nestedSubTag01: {
      '00': 'Acquirer / Bank BIN',
      '01': 'Merchant / Consumer Account ID',
    },
  },
  {
    guid: 'A000000677010111',
    name: 'PromptPay',
    subTags: {
      '00': 'Globally Unique Identifier',
      '01': 'Mobile Number',
      '02': 'National ID / Tax ID',
      '03': 'E-Wallet ID',
      '04': 'Bank Account',
    },
  },
  {
    guid: 'A000000677010112',
    name: 'PromptPay Bill Payment',
    subTags: {
      '00': 'Globally Unique Identifier',
      '01': 'Biller ID',
      '02': 'Reference 1',
      '03': 'Reference 2',
    },
  },
  {
    guid: 'BR.GOV.BCB.PIX',
    name: 'Pix (Brazil)',
    subTags: {
      '00': 'Globally Unique Identifier',
      '01': 'Pix Key',
      '02': 'Description',
      '25': 'Dynamic QR URL',
    },
  },
  {
    guid: 'SG.PAYNOW',
    name: 'PayNow (Singapore)',
    subTags: {
      '00': 'Globally Unique Identifier',
      '01': 'Proxy Type',
      '02': 'Proxy Value',
      '03': 'Editable Transaction Amount Indicator',
      '04': 'Expiry Date',
    },
  },
  {
    guid: 'ID.CO.QRIS.WWW',
    name: 'QRIS (Indonesia)',
    subTags: {
      '00': 'Globally Unique Identifier',
      '01': 'Merchant PAN',
      '02': 'Merchant ID',
      '03': 'Criteria',
    },
  },
];

const CURRENCY_CODES = {
  '704': 'VND',
  '840': 'USD',
  '978': 'EUR',
  '826': 'GBP',
  '392': 'JPY',
  '702': 'SGD',
  '764': 'THB',
  '986': 'BRL',
  '360': 'IDR',
  '458': 'MYR',
  '608': 'PHP',
  '156': 'CNY',
  '410': 'KRW',
  '036': 'AUD',
  '124': 'CAD',
};

/**
 * Computes exact CRC-16/CCITT-FALSE (polynomial 0x1021, initial value 0xFFFF).
 * Returns an uppercase 4-character hexadecimal string.
 * @param {string} str
 * @returns {string}
 */
export function crc16CcittFalse(str) {
  const bytes = textEncoder.encode(String(str ?? ''));
  let crc = 0xffff;

  for (let i = 0; i < bytes.length; i += 1) {
    crc ^= bytes[i] << 8;
    for (let bit = 0; bit < 8; bit += 1) {
      if ((crc & 0x8000) !== 0) {
        crc = ((crc << 1) ^ 0x1021) & 0xffff;
      } else {
        crc = (crc << 1) & 0xffff;
      }
    }
  }

  return crc.toString(16).toUpperCase().padStart(4, '0');
}

/**
 * Low-level TLV parser for EMVCo strings.
 * @param {string} str
 * @param {string[]} warnings
 * @param {string} context
 * @returns {Array<{tag: string, length: number, value: string}>}
 */
function parseTlvFlat(str, warnings, context = 'root') {
  const nodes = [];
  let offset = 0;

  while (offset < str.length) {
    if (offset + 4 > str.length) {
      warnings.push(`Truncated TLV header in ${context} at offset ${offset}`);
      break;
    }

    const tag = str.slice(offset, offset + 2);
    const lenStr = str.slice(offset + 2, offset + 4);
    if (!/^\d{2}$/.test(lenStr)) {
      warnings.push(`Invalid TLV length "${lenStr}" for tag ${tag} in ${context} at offset ${offset}`);
      break;
    }

    const length = Number.parseInt(lenStr, 10);
    const valueStart = offset + 4;
    const valueEnd = valueStart + length;

    if (valueEnd > str.length) {
      warnings.push(
        `Truncated TLV value for tag ${tag} in ${context}: expected ${length} chars, got ${str.length - valueStart}`,
      );
      nodes.push({
        tag,
        length,
        value: str.slice(valueStart),
      });
      break;
    }

    nodes.push({
      tag,
      length,
      value: str.slice(valueStart, valueEnd),
    });

    offset = valueEnd;
  }

  return nodes;
}

/**
 * Checks if a string can be cleanly parsed as a valid non-empty TLV sequence.
 * @param {string} str
 * @returns {boolean}
 */
function isValidTlvSequence(str) {
  if (typeof str !== 'string' || str.length < 4) return false;
  let offset = 0;
  let count = 0;
  while (offset < str.length) {
    if (offset + 4 > str.length) return false;
    const tag = str.slice(offset, offset + 2);
    const lenStr = str.slice(offset + 2, offset + 4);
    if (!/^[0-9A-Za-z]{2}$/.test(tag) || !/^\d{2}$/.test(lenStr)) return false;
    const length = Number.parseInt(lenStr, 10);
    offset += 4 + length;
    if (offset > str.length) return false;
    count += 1;
  }
  return count > 0 && offset === str.length;
}

function findSchemeByGuid(guid) {
  if (!guid) return null;
  const upper = guid.toUpperCase();
  return KNOWN_SCHEMES.find((s) => s.guid.toUpperCase() === upper) ?? null;
}

function getRootTagName(tag) {
  if (ROOT_TAG_NAMES[tag]) return ROOT_TAG_NAMES[tag];
  const num = Number.parseInt(tag, 10);
  if (num >= 2 && num <= 25) return 'Merchant Account Information (Primitive)';
  if (num >= 26 && num <= 51) return 'Merchant Account Information';
  if (num >= 65 && num <= 79) return 'RFU for EMVCo';
  if (num >= 80 && num <= 99) return 'Unreserved Template';
  return `Tag ${tag}`;
}

/**
 * Expands a Merchant Account Information template (Tags 26-51).
 */
function expandMerchantAccountTemplate(node, warnings) {
  const subNodes = parseTlvFlat(node.value, warnings, `tag ${node.tag}`);
  const guidNode = subNodes.find((n) => n.tag === '00');
  const scheme = findSchemeByGuid(guidNode?.value);

  const children = subNodes.map((child) => {
    const childName =
      scheme?.subTags?.[child.tag] ??
      (child.tag === '00' ? 'Globally Unique Identifier' : `Sub-tag ${child.tag}`);

    const enriched = {
      tag: child.tag,
      length: child.length,
      value: child.value,
      name: childName,
    };

    // VietQR / NAPAS Tag 01 contains nested TLV (00 = Bank BIN, 01 = Account Number)
    if (scheme?.nestedSubTag01 && child.tag === '01' && isValidTlvSequence(child.value)) {
      const nestedNodes = parseTlvFlat(child.value, warnings, `tag ${node.tag}.01`);
      enriched.children = nestedNodes.map((grandChild) => ({
        tag: grandChild.tag,
        length: grandChild.length,
        value: grandChild.value,
        name: scheme.nestedSubTag01[grandChild.tag] ?? `Sub-tag ${grandChild.tag}`,
      }));
    }

    return enriched;
  });

  return {
    ...node,
    name: scheme ? `Merchant Account Information (${scheme.name})` : getRootTagName(node.tag),
    ...(scheme ? { scheme: scheme.name, guid: guidNode.value } : guidNode ? { guid: guidNode.value } : {}),
    children,
  };
}

/**
 * Parses an EMVCo Merchant-Presented Mode QR payload string recursively,
 * expanding nested templates and verifying CRC-16/CCITT-FALSE.
 * @param {string} payload
 */
export function parseEmvcoQr(payload) {
  const warnings = [];
  if (typeof payload !== 'string' || payload.trim().length === 0) {
    return {
      validCrc: false,
      declaredCrc: null,
      computedCrc: null,
      tags: [],
      summary: {},
      warnings: ['Empty EMVCo QR payload'],
    };
  }

  const raw = payload.trim();
  const rootNodes = parseTlvFlat(raw, warnings, 'root');

  const tags = rootNodes.map((node) => {
    const num = Number.parseInt(node.tag, 10);

    if (num >= 26 && num <= 51 && isValidTlvSequence(node.value)) {
      return expandMerchantAccountTemplate(node, warnings);
    }

    if (node.tag === '62' && isValidTlvSequence(node.value)) {
      const subNodes = parseTlvFlat(node.value, warnings, 'tag 62');
      return {
        ...node,
        name: ROOT_TAG_NAMES['62'],
        children: subNodes.map((child) => ({
          ...child,
          name: ADDITIONAL_DATA_TAG_NAMES[child.tag] ?? `Additional Data Sub-tag ${child.tag}`,
        })),
      };
    }

    if (node.tag === '64' && isValidTlvSequence(node.value)) {
      const subNodes = parseTlvFlat(node.value, warnings, 'tag 64');
      return {
        ...node,
        name: ROOT_TAG_NAMES['64'],
        children: subNodes.map((child) => ({
          ...child,
          name: LANGUAGE_TEMPLATE_TAG_NAMES[child.tag] ?? `Language Sub-tag ${child.tag}`,
        })),
      };
    }

    if (num >= 80 && num <= 99 && isValidTlvSequence(node.value)) {
      const subNodes = parseTlvFlat(node.value, warnings, `tag ${node.tag}`);
      return {
        ...node,
        name: getRootTagName(node.tag),
        children: subNodes.map((child) => ({
          ...child,
          name: child.tag === '00' ? 'Globally Unique Identifier' : `Sub-tag ${child.tag}`,
        })),
      };
    }

    return {
      ...node,
      name: getRootTagName(node.tag),
    };
  });

  // Validate required Tag 00
  if (!tags.some((t) => t.tag === '00')) {
    warnings.push('Missing mandatory Tag 00 (Payload Format Indicator)');
  }

  // CRC verification
  const crcTag = tags.find((t) => t.tag === '63');
  let declaredCrc = null;
  let computedCrc = null;
  let validCrc = false;

  if (!crcTag) {
    warnings.push('Missing mandatory Tag 63 (CRC)');
  } else {
    declaredCrc = crcTag.value.toUpperCase();
    const lastTag = tags[tags.length - 1];
    if (lastTag.tag !== '63') {
      warnings.push('Tag 63 (CRC) must be the last tag in the payload');
    }
    const crcMarkerIndex = raw.lastIndexOf('6304');
    if (crcMarkerIndex !== -1 && crcMarkerIndex + 4 <= raw.length) {
      const dataToHash = raw.slice(0, crcMarkerIndex + 4);
      computedCrc = crc16CcittFalse(dataToHash);
      validCrc = declaredCrc === computedCrc;
      if (!validCrc) {
        warnings.push(`CRC mismatch: declared ${declaredCrc}, computed ${computedCrc}`);
      }
    } else {
      warnings.push('Tag 63 (CRC) does not have standard length 04');
    }
  }

  // Build summary
  const byTag = Object.fromEntries(tags.map((t) => [t.tag, t]));
  const merchantAccountTags = tags.filter((t) => {
    const n = Number.parseInt(t.tag, 10);
    return n >= 26 && n <= 51;
  });
  const primaryMerchantTag = merchantAccountTags.find((t) => t.scheme) ?? merchantAccountTags[0] ?? null;

  const additionalChildren = Object.fromEntries(
    (byTag['62']?.children ?? []).map((c) => [c.tag, c.value]),
  );

  const currencyNumeric = byTag['53']?.value ?? null;
  const initiationRaw = byTag['01']?.value ?? null;
  const initiationMethod =
    initiationRaw === '11' ? 'Static (11)' : initiationRaw === '12' ? 'Dynamic (12)' : initiationRaw;

  const summary = {
    payloadFormat: byTag['00']?.value ?? null,
    initiationMethod,
    scheme: primaryMerchantTag?.scheme ?? null,
    guid: primaryMerchantTag?.guid ?? null,
    mcc: byTag['52']?.value ?? null,
    currencyCode: currencyNumeric,
    currency: currencyNumeric ? CURRENCY_CODES[currencyNumeric] ?? currencyNumeric : null,
    amount: byTag['54']?.value ?? null,
    countryCode: byTag['58']?.value ?? null,
    merchantName: byTag['59']?.value ?? null,
    merchantCity: byTag['60']?.value ?? null,
    billNumber: additionalChildren['01'] ?? null,
    mobileNumber: additionalChildren['02'] ?? null,
    storeLabel: additionalChildren['03'] ?? null,
    referenceLabel: additionalChildren['05'] ?? null,
    terminalLabel: additionalChildren['07'] ?? null,
    purpose: additionalChildren['08'] ?? null,
  };

  return {
    validCrc,
    declaredCrc,
    computedCrc,
    tags,
    summary,
    warnings,
  };
}

/**
 * Serializes a TLV tag tree node recursively, recalculating lengths.
 * @param {Array<{tag: string, value?: string, children?: Array}>} nodes
 * @returns {string}
 */
function serializeTlvNodes(nodes) {
  let out = '';
  for (const node of nodes) {
    if (!node || typeof node.tag !== 'string' || node.tag.length !== 2) {
      throw new Error(`Invalid EMVCo tag: ${JSON.stringify(node?.tag)}`);
    }
    const val =
      Array.isArray(node.children) && node.children.length > 0
        ? serializeTlvNodes(node.children)
        : String(node.value ?? '');

    if (val.length > 99) {
      throw new Error(`Value for tag ${node.tag} exceeds EMVCo maximum length of 99 characters`);
    }
    const lenStr = String(val.length).padStart(2, '0');
    out += `${node.tag}${lenStr}${val}`;
  }
  return out;
}

/**
 * Builds a canonical EMVCo MPM QR string from a TLV tag tree,
 * automatically recalculating all nested template lengths and Tag 63 CRC-16.
 * @param {Array<{tag: string, value?: string, children?: Array}>} tags
 * @returns {string}
 */
export function buildEmvcoQr(tags) {
  if (!Array.isArray(tags)) {
    throw new Error('tags must be an array of TLV objects');
  }
  const withoutCrc = tags.filter((t) => t.tag !== '63');
  const body = serializeTlvNodes(withoutCrc);
  const payloadWithCrcHeader = `${body}6304`;
  const crc = crc16CcittFalse(payloadWithCrcHeader);
  return `${payloadWithCrcHeader}${crc}`;
}
