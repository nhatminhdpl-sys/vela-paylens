/**
 * Pro Batch Payment Log Parser & PCI-Safe CSV / JSON Exporter.
 * Zero-dependency ES module (Node 18+ & modern browsers).
 */

import { parseEmvcoQr } from './emvco.js';
import { parseIso8583 } from './iso8583.js';
import { flattenEmvcoTags } from './diff.js';
import { maskPan, maskSensitiveText } from './panMask.js';

function detectProtocol(line) {
  if (line.startsWith('0002')) {
    return 'emvco';
  }
  if (/^\d{4}[0-9A-Fa-f]{16}/.test(line) || /^\d{4}/.test(line)) {
    return 'iso8583';
  }
  return 'unknown';
}

function maskTrack2Value(value) {
  const sepMatch = String(value).match(/[=D]/);
  if (sepMatch) {
    const idx = sepMatch.index;
    const panPart = value.slice(0, idx);
    const sep = value[idx];
    const tailLen = value.length - idx - 1;
    return `${maskPan(panPart)}${sep}${'*'.repeat(tailLen)}`;
  }
  return '*'.repeat(String(value).length);
}

/**
 * Guarantees PCI-safe masking for any sensitive key or Luhn-valid PAN in exported values.
 * @param {string} key
 * @param {unknown} value
 * @returns {string}
 */
function maskExportFieldValue(key, value) {
  if (value === null || value === undefined) return '';
  let str = String(value);
  const k = String(key ?? '').trim().toLowerCase();

  if (k === 'de 2' || k === 'pan' || k === 'cardnumber' || k === 'accountnumber') {
    str = maskPan(str);
  } else if (k === 'de 52' || k === 'pin' || k === 'de 45' || k === 'track1') {
    str = '*'.repeat(str.length);
  } else if (k === 'de 35' || k === 'track2') {
    str = maskTrack2Value(str);
  }

  return maskSensitiveText(str);
}

function maskSummaryObject(summary, maskPanField) {
  if (!summary || typeof summary !== 'object') return {};
  const out = {};
  for (const [k, v] of Object.entries(summary)) {
    if (typeof v === 'string') {
      out[k] = maskPanField ? maskExportFieldValue(k, v) : v;
    } else {
      out[k] = v;
    }
  }
  return out;
}

function parseSingleEmvcoLine(line, lineNumber, maskPanField) {
  try {
    const parsed = parseEmvcoQr(line);
    const flat = flattenEmvcoTags(parsed.tags);
    const fields = {};
    for (const entry of flat) {
      fields[entry.path] = maskPanField ? maskSensitiveText(entry.value) : entry.value;
    }

    const ok = Boolean(parsed.validCrc && parsed.tags.length > 0);
    const summary = {
      ...maskSummaryObject(parsed.summary, maskPanField),
      validCrc: parsed.validCrc,
    };

    if (!ok) {
      return {
        lineNumber,
        protocol: 'emvco',
        ok: false,
        error: parsed.warnings[0] ?? 'Invalid EMVCo QR payload',
        summary,
        fields,
      };
    }

    return {
      lineNumber,
      protocol: 'emvco',
      ok: true,
      summary,
      fields,
    };
  } catch (err) {
    return {
      lineNumber,
      protocol: 'emvco',
      ok: false,
      error: err?.message ?? 'Failed to parse EMVCo QR payload',
      summary: {},
      fields: {},
    };
  }
}

function parseSingleIso8583Line(line, lineNumber, maskPanField) {
  try {
    const parsed = parseIso8583(line, { maskPanField });
    const fields = { MTI: parsed.mti };

    for (const f of parsed.fields) {
      const key = `DE ${f.bit}`;
      fields[key] = maskPanField && !f.masked ? maskSensitiveText(f.value) : f.value;
    }

    const summary = {
      mti: parsed.mti,
      description: parsed.mtiInfo.description,
      amount: parsed.fieldsByBit[4]?.value ?? null,
      currency: parsed.fieldsByBit[49]?.value ?? null,
      responseCode: parsed.fieldsByBit[39]?.value ?? null,
      responseMeaning: parsed.fieldsByBit[39]?.meaning ?? null,
    };

    return {
      lineNumber,
      protocol: 'iso8583',
      ok: true,
      summary,
      fields,
    };
  } catch (err) {
    return {
      lineNumber,
      protocol: 'iso8583',
      ok: false,
      error: err?.message ?? 'Failed to parse ISO 8583 message',
      summary: {},
      fields: {},
    };
  }
}

/**
 * Parses a multi-line payment log containing EMVCo QR and/or ISO 8583 messages.
 * Skips empty lines and never throws on malformed individual lines.
 * @param {string} multilineText
 * @param {'auto'|'emvco'|'iso8583'} [protocol='auto']
 * @param {{ maskPanField?: boolean }} [options]
 * @returns {{
 *   total: number,
 *   parsed: number,
 *   failed: number,
 *   rows: Array<{lineNumber: number, protocol: string, ok: boolean, error?: string, summary: object, fields: object}>
 * }}
 */
export function parseBatchLines(multilineText, protocol = 'auto', { maskPanField = true } = {}) {
  if (typeof multilineText !== 'string' || multilineText.trim().length === 0) {
    return { total: 0, parsed: 0, failed: 0, rows: [] };
  }

  const normalizedProtocol = protocol ? String(protocol).toLowerCase() : 'auto';
  const rawLines = multilineText.split(/\r?\n/);
  const rows = [];
  let parsedCount = 0;
  let failedCount = 0;

  for (let i = 0; i < rawLines.length; i += 1) {
    const trimmed = rawLines[i].trim();
    if (trimmed.length === 0) continue;

    const lineNumber = i + 1;
    const lineProtocol = normalizedProtocol === 'auto' ? detectProtocol(trimmed) : normalizedProtocol;

    let row;
    if (lineProtocol === 'emvco') {
      row = parseSingleEmvcoLine(trimmed, lineNumber, maskPanField);
    } else if (lineProtocol === 'iso8583') {
      row = parseSingleIso8583Line(trimmed, lineNumber, maskPanField);
    } else {
      row = {
        lineNumber,
        protocol: lineProtocol,
        ok: false,
        error:
          lineProtocol === 'unknown'
            ? 'Unrecognized payment message format'
            : `Unsupported protocol: ${lineProtocol}`,
        summary: {},
        fields: {},
      };
    }

    if (row.ok) {
      parsedCount += 1;
    } else {
      failedCount += 1;
    }
    rows.push(row);
  }

  return {
    total: rows.length,
    parsed: parsedCount,
    failed: failedCount,
    rows,
  };
}

function formatSummaryForCsv(summary) {
  if (summary === null || summary === undefined) return '';
  if (typeof summary === 'string') return maskSensitiveText(summary);
  if (typeof summary !== 'object') return String(summary);

  const parts = [];
  for (const [key, val] of Object.entries(summary)) {
    if (val === null || val === undefined || val === '') continue;
    parts.push(`${key}=${maskExportFieldValue(key, val)}`);
  }
  return parts.join('; ');
}

function escapeCsvCell(rawValue) {
  let str = rawValue === null || rawValue === undefined ? '' : String(rawValue);

  // Neutralize spreadsheet formula injection (OWASP CSV injection)
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }

  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

/**
 * Serializes a batch parse result to RFC 4180 CSV with formula-injection protection
 * and guaranteed PCI-DSS PAN masking.
 * @param {{ rows?: Array }} batchResult
 * @returns {string}
 */
export function exportBatchCsv(batchResult) {
  const rows = Array.isArray(batchResult?.rows) ? batchResult.rows : [];
  const fieldKeySet = new Set();

  for (const row of rows) {
    if (row?.fields && typeof row.fields === 'object') {
      for (const key of Object.keys(row.fields)) {
        fieldKeySet.add(key);
      }
    }
  }

  const fixedCols = ['lineNumber', 'protocol', 'ok', 'error', 'summary'];
  const fieldCols = [...fieldKeySet];
  const headers = [...fixedCols, ...fieldCols];

  const lines = [headers.map((h) => escapeCsvCell(h)).join(',')];

  for (const row of rows) {
    const baseCells = [
      row?.lineNumber ?? '',
      row?.protocol ?? '',
      Boolean(row?.ok),
      row?.error ? maskSensitiveText(String(row.error)) : '',
      formatSummaryForCsv(row?.summary),
    ];

    const fieldCells = fieldCols.map((col) => {
      const hasVal = row?.fields && Object.prototype.hasOwnProperty.call(row.fields, col);
      return hasVal ? maskExportFieldValue(col, row.fields[col]) : '';
    });

    const allCells = [...baseCells, ...fieldCells].map((cell) => escapeCsvCell(cell));
    lines.push(allCells.join(','));
  }

  return lines.join('\r\n');
}

/**
 * Serializes a batch parse result to pretty-printed JSON with guaranteed PCI-DSS masking.
 * @param {{ total?: number, parsed?: number, failed?: number, rows?: Array }} batchResult
 * @returns {string}
 */
export function exportBatchJson(batchResult) {
  const rows = Array.isArray(batchResult?.rows) ? batchResult.rows : [];
  const maskedRows = rows.map((row) => {
    const maskedFields = {};
    if (row?.fields && typeof row.fields === 'object') {
      for (const [k, v] of Object.entries(row.fields)) {
        maskedFields[k] = maskExportFieldValue(k, v);
      }
    }

    const out = {
      lineNumber: row?.lineNumber ?? null,
      protocol: row?.protocol ?? 'unknown',
      ok: Boolean(row?.ok),
      ...(row?.error ? { error: maskSensitiveText(String(row.error)) } : {}),
      summary: maskSummaryObject(row?.summary, true),
      fields: maskedFields,
    };
    return out;
  });

  const payload = {
    total: batchResult?.total ?? maskedRows.length,
    parsed: batchResult?.parsed ?? maskedRows.filter((r) => r.ok).length,
    failed: batchResult?.failed ?? maskedRows.filter((r) => !r.ok).length,
    rows: maskedRows,
  };

  return JSON.stringify(payload, null, 2);
}
