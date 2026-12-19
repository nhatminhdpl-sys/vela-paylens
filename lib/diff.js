/**
 * Pro Side-by-Side Message Diff for EMVCo MPM QR Payloads & ISO 8583 Messages.
 * Zero-dependency ES module (Node 18+ & modern browsers).
 */

import { parseEmvcoQr } from './emvco.js';
import { parseIso8583 } from './iso8583.js';
import { maskSensitiveText } from './panMask.js';

/**
 * Flattens an EMVCo parsed tag tree into an ordered list of leaf path entries.
 * @param {Array<{tag: string, name?: string, value?: string, children?: Array}>} tags
 * @param {string} [prefix='']
 * @returns {Array<{path: string, label: string, value: string}>}
 */
export function flattenEmvcoTags(tags, prefix = '') {
  const flat = [];
  if (!Array.isArray(tags)) return flat;

  for (const node of tags) {
    if (!node || typeof node.tag !== 'string') continue;
    const path = prefix ? `${prefix}.${node.tag}` : node.tag;
    if (Array.isArray(node.children) && node.children.length > 0) {
      flat.push(...flattenEmvcoTags(node.children, path));
    } else {
      flat.push({
        path,
        label: node.name ?? `Tag ${node.tag}`,
        value: String(node.value ?? ''),
      });
    }
  }

  return flat;
}

function indexUniqueEntries(entries) {
  const map = new Map();
  const counts = new Map();
  const orderedKeys = [];

  for (const entry of entries) {
    const seen = (counts.get(entry.path) ?? 0) + 1;
    counts.set(entry.path, seen);
    const key = seen === 1 ? entry.path : `${entry.path}#${seen}`;
    map.set(key, { ...entry, path: key });
    orderedKeys.push(key);
  }

  return { map, orderedKeys };
}

function mergeOrderedKeys(keysA, keysB) {
  const merged = [...keysA];
  const seen = new Set(merged);

  for (let i = 0; i < keysB.length; i += 1) {
    const key = keysB[i];
    if (seen.has(key)) continue;

    // Insert before the next key from B that already exists in merged
    let insertAt = merged.length;
    for (let j = i + 1; j < keysB.length; j += 1) {
      const nextIdx = merged.indexOf(keysB[j]);
      if (nextIdx !== -1) {
        insertAt = nextIdx;
        break;
      }
    }
    merged.splice(insertAt, 0, key);
    seen.add(key);
  }

  return merged;
}

function pickEmvcoLabel(labelA, labelB) {
  if (!labelA) return labelB ?? '';
  if (!labelB) return labelA;
  const isGenericA = /^Tag \d{2}$|^Sub-tag \d{2}$/i.test(labelA);
  const isGenericB = /^Tag \d{2}$|^Sub-tag \d{2}$/i.test(labelB);
  if (isGenericA && !isGenericB) return labelB;
  return labelA;
}

function classifyDiffStatus(hasA, hasB, valueA, valueB) {
  if (hasA && !hasB) return 'removed';
  if (!hasA && hasB) return 'added';
  return valueA === valueB ? 'same' : 'changed';
}

function createEmptySummary() {
  return { same: 0, changed: 0, added: 0, removed: 0 };
}

/**
 * Compares two EMVCo MPM QR payload strings side-by-side across all flattened tag paths.
 * @param {string} payloadA
 * @param {string} payloadB
 * @returns {{
 *   rows: Array<{path: string, label: string, valueA: string|null, valueB: string|null, status: 'same'|'changed'|'added'|'removed'}>,
 *   summary: {same: number, changed: number, added: number, removed: number}
 * }}
 */
export function diffEmvcoPayloads(payloadA, payloadB) {
  const parsedA = parseEmvcoQr(payloadA ?? '');
  const parsedB = parseEmvcoQr(payloadB ?? '');

  const indexedA = indexUniqueEntries(flattenEmvcoTags(parsedA.tags));
  const indexedB = indexUniqueEntries(flattenEmvcoTags(parsedB.tags));
  const allPaths = mergeOrderedKeys(indexedA.orderedKeys, indexedB.orderedKeys);

  const rows = [];
  const summary = createEmptySummary();

  for (const path of allPaths) {
    const entryA = indexedA.map.get(path);
    const entryB = indexedB.map.get(path);
    const valueA = entryA ? entryA.value : null;
    const valueB = entryB ? entryB.value : null;
    const status = classifyDiffStatus(Boolean(entryA), Boolean(entryB), valueA, valueB);

    summary[status] += 1;
    rows.push({
      path,
      label: pickEmvcoLabel(entryA?.label, entryB?.label),
      valueA,
      valueB,
      status,
    });
  }

  return { rows, summary };
}

/**
 * Compares two ISO 8583 messages side-by-side across MTI and all present Data Elements (DE 2-128).
 * @param {string} rawA
 * @param {string} rawB
 * @param {{ maskPanField?: boolean }} [options]
 * @returns {{
 *   rows: Array<{field: string, label: string, valueA: string|null, valueB: string|null, status: 'same'|'changed'|'added'|'removed'}>,
 *   summary: {same: number, changed: number, added: number, removed: number}
 * }}
 */
export function diffIso8583Messages(rawA, rawB, { maskPanField = true } = {}) {
  const parsedA = parseIso8583(rawA, { maskPanField });
  const parsedB = parseIso8583(rawB, { maskPanField });

  const rows = [];
  const summary = createEmptySummary();

  const mtiStatus = parsedA.mti === parsedB.mti ? 'same' : 'changed';
  summary[mtiStatus] += 1;
  rows.push({
    field: 'MTI',
    label: 'Message Type Indicator',
    valueA: parsedA.mti,
    valueB: parsedB.mti,
    status: mtiStatus,
  });

  const bitSet = new Set([
    ...parsedA.fields.map((f) => f.bit),
    ...parsedB.fields.map((f) => f.bit),
  ]);
  const sortedBits = [...bitSet].sort((a, b) => a - b);

  for (const bit of sortedBits) {
    const fieldA = parsedA.fieldsByBit[bit];
    const fieldB = parsedB.fieldsByBit[bit];

    let valueA = fieldA ? fieldA.value : null;
    let valueB = fieldB ? fieldB.value : null;

    if (maskPanField) {
      if (valueA !== null && !fieldA.masked) valueA = maskSensitiveText(valueA);
      if (valueB !== null && !fieldB.masked) valueB = maskSensitiveText(valueB);
    }

    const status = classifyDiffStatus(Boolean(fieldA), Boolean(fieldB), valueA, valueB);
    summary[status] += 1;

    rows.push({
      field: `DE ${bit}`,
      label: fieldA?.name ?? fieldB?.name ?? `Data Element ${bit}`,
      valueA,
      valueB,
      status,
    });
  }

  return { rows, summary };
}
