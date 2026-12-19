/**
 * Vela PayLens — Offline-First Developer Workbench UI Controller.
 * Zero external dependencies. 100% XSS-safe DOM rendering (textContent only, never innerHTML).
 */

import { maskSensitiveText } from './lib/panMask.js';
import { parseEmvcoQr, buildEmvcoQr } from './lib/emvco.js';
import { parseIso8583 } from './lib/iso8583.js';
import { parseIso20022Xml } from './lib/iso20022.js';
import { computeHmac, verifyHmac } from './lib/hmac.js';
import { diffEmvcoPayloads, diffIso8583Messages } from './lib/diff.js';
import { parseBatchLines, exportBatchCsv, exportBatchJson } from './lib/batch.js';
import { generateQrSvg } from './lib/qrSvg.js';
import {
  getLicenseState,
  verifyAndActivateLicense,
  clearLicense,
} from './lib/license.js';

// ---------------------------------------------------------------------------
// DOM Helpers (100% XSS-safe — never innerHTML)
// ---------------------------------------------------------------------------

function el(tag, props = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, val] of Object.entries(props)) {
    if (val === null || val === undefined) continue;
    if (key === 'className') {
      node.className = val;
    } else if (key === 'textContent') {
      node.textContent = String(val);
    } else if (key === 'dataset' && typeof val === 'object') {
      for (const [dk, dv] of Object.entries(val)) {
        node.dataset[dk] = String(dv);
      }
    } else if (key.startsWith('on') && typeof val === 'function') {
      node.addEventListener(key.slice(2).toLowerCase(), val);
    } else {
      node.setAttribute(key, String(val));
    }
  }
  const list = Array.isArray(children) ? children : [children];
  for (const child of list) {
    if (child === null || child === undefined) continue;
    if (typeof child === 'string' || typeof child === 'number') {
      node.appendChild(document.createTextNode(String(child)));
    } else {
      node.appendChild(child);
    }
  }
  return node;
}

function makeBadge(text, variant = 'neutral') {
  return el('span', { className: `badge badge-${variant}`, textContent: text });
}

function makeMetric(label, value) {
  return el('div', { className: 'metric-box' }, [
    el('div', { className: 'metric-label', textContent: label }),
    el('div', { className: 'metric-value', textContent: value ?? '—' }),
  ]);
}

function makeAlert(text, variant = 'info') {
  return el('div', { className: `alert alert-${variant}`, textContent: text });
}

function makeEmptyRow(colSpan, message) {
  return el('tr', {}, [
    el('td', {
      colspan: String(colSpan),
      className: 'muted',
      textContent: message,
    }),
  ]);
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = el('a', { href: url, download: filename });
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function copyTextToClipboard(text, buttonEl, originalLabel) {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    buttonEl.textContent = 'Copied!';
    setTimeout(() => {
      buttonEl.textContent = originalLabel;
    }, 1500);
  } catch {
    buttonEl.textContent = 'Copy Failed';
    setTimeout(() => {
      buttonEl.textContent = originalLabel;
    }, 1500);
  }
}

// ---------------------------------------------------------------------------
// Deterministic Sample Fixtures
// ---------------------------------------------------------------------------

const SAMPLE_VIETQR = buildEmvcoQr([
  { tag: '00', value: '01' },
  { tag: '01', value: '12' },
  {
    tag: '38',
    children: [
      { tag: '00', value: 'A000000727' },
      {
        tag: '01',
        children: [
          { tag: '00', value: '970436' },
          { tag: '01', value: '0123456789' },
        ],
      },
      { tag: '02', value: 'QRIBFTTA' },
    ],
  },
  { tag: '53', value: '704' },
  { tag: '54', value: '150000' },
  { tag: '58', value: 'VN' },
  { tag: '59', value: 'VELA COFFEE' },
  { tag: '60', value: 'HO CHI MINH' },
  {
    tag: '62',
    children: [
      { tag: '01', value: 'INV-2026-01' },
      { tag: '08', value: 'Thanh toan don hang' },
    ],
  },
]);

const SAMPLE_VIETQR_MODIFIED = buildEmvcoQr([
  { tag: '00', value: '01' },
  { tag: '01', value: '12' },
  {
    tag: '38',
    children: [
      { tag: '00', value: 'A000000727' },
      {
        tag: '01',
        children: [
          { tag: '00', value: '970436' },
          { tag: '01', value: '0123456789' },
        ],
      },
      { tag: '02', value: 'QRIBFTTA' },
    ],
  },
  { tag: '53', value: '704' },
  { tag: '54', value: '275000' },
  { tag: '58', value: 'VN' },
  { tag: '59', value: 'VELA COFFEE' },
  { tag: '60', value: 'HO CHI MINH' },
  {
    tag: '62',
    children: [
      { tag: '01', value: 'INV-2026-02' },
      { tag: '07', value: 'POS-04' },
      { tag: '08', value: 'Thanh toan don hang' },
    ],
  },
]);

const SAMPLE_EMVCO_PIX = buildEmvcoQr([
  { tag: '00', value: '01' },
  { tag: '01', value: '11' },
  {
    tag: '26',
    children: [
      { tag: '00', value: 'br.gov.bcb.pix' },
      { tag: '01', value: 'pay@vela.dev' },
      { tag: '02', value: 'Vela PayLens Demo' },
    ],
  },
  { tag: '52', value: '5812' },
  { tag: '53', value: '986' },
  { tag: '54', value: '49.90' },
  { tag: '58', value: 'BR' },
  { tag: '59', value: 'VELA LABS' },
  { tag: '60', value: 'SAO PAULO' },
]);

function buildIsoBitmap(bits, offset = 0) {
  let hex = '';
  for (let i = 0; i < 16; i += 1) {
    let nibble = 0;
    for (let b = 0; b < 4; b += 1) {
      const bitNum = offset + i * 4 + b + 1;
      if (bits.includes(bitNum)) {
        nibble |= 8 >> b;
      }
    }
    hex += nibble.toString(16).toUpperCase();
  }
  return hex;
}

const SAMPLE_ISO_0200 =
  '0200' +
  buildIsoBitmap([2, 3, 4, 7, 11, 35, 41, 49, 52], 0) +
  '164111111111111111' +
  '000000' +
  '000000015000' +
  '1219135752' +
  '123456' +
  '284111111111111111=28121011234' +
  'TERM0001' +
  '840' +
  'ABCDEF0123456789';

const SAMPLE_ISO_0210 =
  '0210' +
  buildIsoBitmap([3, 4, 11, 37, 38, 39], 0) +
  '000000' +
  '000000015000' +
  '123456' +
  '000123456789' +
  'AUTH99' +
  '00';

const SAMPLE_PAIN_001 = `<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09">
  <CstmrCdtTrfInitn>
    <GrpHdr>
      <MsgId>MSG-PAIN-2026-001</MsgId>
      <CreDtTm>2026-12-19T13:57:52Z</CreDtTm>
      <NbOfTxs>1</NbOfTxs>
      <CtrlSum>1250.50</CtrlSum>
    </GrpHdr>
    <PmtInf>
      <PmtInfId>PMT-001</PmtInfId>
      <Dbtr><Nm>Vela Corp &amp; Co</Nm></Dbtr>
      <DbtrAcct><Id><IBAN>DE89370400440532013000</IBAN></Id></DbtrAcct>
      <DbtrAgt><FinInstnId><BICFI>COBADEFFXXX</BICFI></FinInstnId></DbtrAgt>
      <CdtTrfTxInf>
        <PmtId>
          <EndToEndId>E2E-1001</EndToEndId>
          <TxId>TX-1001</TxId>
        </PmtId>
        <Amt><InstdAmt Ccy="EUR">1250.50</InstdAmt></Amt>
        <CdtrAgt><FinInstnId><BICFI>BNPAFRPPXXX</BICFI></FinInstnId></CdtrAgt>
        <Cdtr><Nm>Acme Supplies SAS</Nm></Cdtr>
        <CdtrAcct><Id><IBAN>FR7630006000011234567890189</IBAN></Id></CdtrAcct>
        <RmtInf><Ustrd>Invoice 2026-99</Ustrd></RmtInf>
      </CdtTrfTxInf>
    </PmtInf>
  </CstmrCdtTrfInitn>
</Document>`;

const SAMPLE_PACS_008 = `<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08">
  <FIToFICstmrCdtTrf>
    <GrpHdr>
      <MsgId>PACS008-999</MsgId>
      <CreDtTm>2026-12-19T14:00:00Z</CreDtTm>
      <NbOfTxs>1</NbOfTxs>
      <CtrlSum>5000.00</CtrlSum>
    </GrpHdr>
    <CdtTrfTxInf>
      <PmtId>
        <EndToEndId>E2E-PACS-01</EndToEndId>
        <TxId>TX-PACS-01</TxId>
      </PmtId>
      <IntrBkSttlmAmt Ccy="USD">5000.00</IntrBkSttlmAmt>
      <Dbtr><Nm>Global Sender LLC</Nm></Dbtr>
      <DbtrAcct><Id><IBAN>GB29NWBK60161331926819</IBAN></Id></DbtrAcct>
      <DbtrAgt><FinInstnId><BICFI>NWBKGB2LXXX</BICFI></FinInstnId></DbtrAgt>
      <CdtrAgt><FinInstnId><BICFI>CHASUS33XXX</BICFI></FinInstnId></CdtrAgt>
      <Cdtr><Nm>US Beneficiary Inc</Nm></Cdtr>
      <CdtrAcct><Id><Othr><Id>US-ACCT-445566</Id></Othr></Id></CdtrAcct>
      <RmtInf><Ustrd>Settlement Q4</Ustrd></RmtInf>
    </CdtTrfTxInf>
  </FIToFICstmrCdtTrf>
</Document>`;

const SAMPLE_BATCH_LOG = [
  SAMPLE_VIETQR,
  SAMPLE_ISO_0200,
  SAMPLE_ISO_0210,
].join('\n');

// ---------------------------------------------------------------------------
// Application State
// ---------------------------------------------------------------------------

const state = {
  maskPan: true,
  license: { isPro: false, licenseKey: null, verifiedAt: null, status: 'free' },
  emvcoParsedTags: [],
  emvcoLastSvg: null,
  emvcoPreviewObjectUrl: null,
  emvcoRebuiltString: '',
  hmacLastDigest: '',
  batchLastResult: null,
};

// ---------------------------------------------------------------------------
// Global UI Elements
// ---------------------------------------------------------------------------

const pciMaskToggle = document.getElementById('pci-mask-toggle');
const licenseStatusBadge = document.getElementById('license-status-badge');
const openLicenseModalBtn = document.getElementById('open-license-modal-btn');
const closeLicenseModalBtn = document.getElementById('close-license-modal-btn');
const licenseModal = document.getElementById('license-modal');
const licenseKeyInput = document.getElementById('license-key-input');
const activateLicenseBtn = document.getElementById('activate-license-btn');
const deactivateLicenseBtn = document.getElementById('deactivate-license-btn');
const licenseModalFeedback = document.getElementById('license-modal-feedback');

function openLicenseModal() {
  licenseModal.classList.remove('hidden');
  licenseKeyInput.focus();
}

function closeLicenseModal() {
  licenseModal.classList.add('hidden');
}

function updateLicenseUI() {
  const { isPro, status, licenseKey } = state.license;

  if (isPro) {
    licenseStatusBadge.className = 'badge badge-pro';
    licenseStatusBadge.textContent = status === 'offline_grace' ? 'Pro (Offline Grace)' : 'Pro Active';
    deactivateLicenseBtn.classList.remove('hidden');
    if (licenseKey && !licenseKeyInput.value) {
      licenseKeyInput.value = licenseKey;
    }
  } else {
    licenseStatusBadge.className = 'badge badge-free';
    licenseStatusBadge.textContent = 'Free';
    deactivateLicenseBtn.classList.add('hidden');
  }

  // Toggle Pro sections
  const emvcoLock = document.getElementById('emvco-pro-lock');
  const emvcoWorkspace = document.getElementById('emvco-pro-workspace');
  const diffLock = document.getElementById('diff-pro-lock');
  const batchLock = document.getElementById('batch-pro-lock');
  const batchParseBtn = document.getElementById('batch-parse-btn');
  const batchExportCsvBtn = document.getElementById('batch-export-csv-btn');
  const batchExportJsonBtn = document.getElementById('batch-export-json-btn');

  emvcoLock.classList.toggle('hidden', isPro);
  emvcoWorkspace.classList.toggle('hidden', !isPro);
  diffLock.classList.toggle('hidden', isPro);
  batchLock.classList.toggle('hidden', isPro);

  if (!isPro) {
    batchExportCsvBtn.disabled = true;
    batchExportJsonBtn.disabled = true;
  } else if (state.batchLastResult && state.batchLastResult.total > 0) {
    batchExportCsvBtn.disabled = false;
    batchExportJsonBtn.disabled = false;
  }

  batchParseBtn.textContent = isPro ? 'Parse Batch Log' : 'Unlock Pro to Parse Batch';
}

function renderLicenseFeedback(status) {
  licenseModalFeedback.replaceChildren();
  if (status === 'active') {
    licenseModalFeedback.appendChild(
      makeAlert('License active! All Vela PayLens Pro features are unlocked and cached for offline use.', 'success'),
    );
  } else if (status === 'offline_grace') {
    licenseModalFeedback.appendChild(
      makeAlert('Offline grace mode active: Pro features remain unlocked while api.polar.sh is unreachable.', 'warn'),
    );
  } else if (status === 'invalid') {
    licenseModalFeedback.appendChild(
      makeAlert('License key is invalid, revoked, or expired. Check your Polar.sh receipt and try again.', 'error'),
    );
  } else if (status === 'network_error') {
    licenseModalFeedback.appendChild(
      makeAlert('Could not reach api.polar.sh. Connect to the internet once to activate your Pro license.', 'warn'),
    );
  }
}

// ---------------------------------------------------------------------------
// Tab Navigation
// ---------------------------------------------------------------------------

const tabButtons = [...document.querySelectorAll('.tab-btn')];
const tabPanels = [...document.querySelectorAll('.tab-panel')];

function activateTab(tabId) {
  for (const btn of tabButtons) {
    const selected = btn.dataset.tab === tabId;
    btn.setAttribute('aria-selected', String(selected));
  }
  for (const panel of tabPanels) {
    panel.classList.toggle('active', panel.id === `panel-${tabId}`);
  }
}

for (const btn of tabButtons) {
  btn.addEventListener('click', () => activateTab(btn.dataset.tab));
}

// ---------------------------------------------------------------------------
// TAB 1: EMVCo QR / VietQR + Pro Builder
// ---------------------------------------------------------------------------

const emvcoInput = document.getElementById('emvco-input');
const emvcoCrcBar = document.getElementById('emvco-crc-bar');
const emvcoWarnings = document.getElementById('emvco-warnings');
const emvcoSummary = document.getElementById('emvco-summary');
const emvcoTableBody = document.getElementById('emvco-table-body');
const emvcoEditTbody = document.getElementById('emvco-edit-tbody');
const emvcoRebuildBtn = document.getElementById('emvco-rebuild-btn');
const emvcoCopyRebuiltBtn = document.getElementById('emvco-copy-rebuilt-btn');
const emvcoRebuiltOutput = document.getElementById('emvco-rebuilt-output');
const emvcoBuilderFeedback = document.getElementById('emvco-builder-feedback');
const emvcoQrPreview = document.getElementById('emvco-qr-preview');
const emvcoQrMeta = document.getElementById('emvco-qr-meta');
const emvcoDownloadSvgBtn = document.getElementById('emvco-download-svg-btn');
const emvcoDownloadPngBtn = document.getElementById('emvco-download-png-btn');

function cloneTlvTree(nodes) {
  return nodes.map((n) => ({
    tag: n.tag,
    name: n.name,
    value: n.value,
    ...(Array.isArray(n.children) ? { children: cloneTlvTree(n.children) } : {}),
  }));
}

function appendTlvRows(tbody, nodes, depth = 0) {
  for (const node of nodes) {
    const indentClass = depth === 1 ? 'tlv-indent-1' : depth >= 2 ? 'tlv-indent-2' : '';
    const displayValue = state.maskPan ? maskSensitiveText(String(node.value ?? '')) : String(node.value ?? '');

    const row = el('tr', {}, [
      el('td', { className: `cell-tag ${indentClass}`.trim(), textContent: node.tag }),
      el('td', { className: 'cell-mono', textContent: String(node.length ?? String(node.value ?? '').length) }),
      el('td', { textContent: node.name ?? `Tag ${node.tag}` }),
      el('td', {
        className: 'cell-mono',
        textContent: Array.isArray(node.children) && node.children.length > 0
          ? `[Nested Template · ${node.children.length} sub-tags]`
          : displayValue,
      }),
    ]);
    tbody.appendChild(row);

    if (Array.isArray(node.children) && node.children.length > 0) {
      appendTlvRows(tbody, node.children, depth + 1);
    }
  }
}

function appendEditableLeafRows(tbody, nodes, prefix = '') {
  for (const node of nodes) {
    if (node.tag === '63' && prefix === '') continue; // Tag 63 CRC is auto-computed
    const path = prefix ? `${prefix}.${node.tag}` : node.tag;
    if (Array.isArray(node.children) && node.children.length > 0) {
      appendEditableLeafRows(tbody, node.children, path);
    } else {
      const input = el('input', {
        type: 'text',
        className: 'inline-edit-input',
        value: String(node.value ?? ''),
        'aria-label': `Edit ${path} ${node.name ?? ''}`,
      });
      input.addEventListener('input', () => {
        node.value = input.value;
      });
      tbody.appendChild(
        el('tr', {}, [
          el('td', { className: 'cell-tag', textContent: path }),
          el('td', { textContent: node.name ?? `Tag ${node.tag}` }),
          el('td', {}, [input]),
        ]),
      );
    }
  }
}

function renderEmvco() {
  const raw = emvcoInput.value.trim();
  emvcoCrcBar.replaceChildren();
  emvcoWarnings.replaceChildren();
  emvcoSummary.replaceChildren();
  emvcoTableBody.replaceChildren();
  emvcoEditTbody.replaceChildren();

  if (!raw) {
    state.emvcoParsedTags = [];
    emvcoTableBody.appendChild(makeEmptyRow(4, 'Paste an EMVCo QR / VietQR payload or load a sample above.'));
    emvcoEditTbody.appendChild(makeEmptyRow(3, 'Parse an EMVCo QR payload above to edit TLV tags.'));
    return;
  }

  const parsed = parseEmvcoQr(raw);
  state.emvcoParsedTags = cloneTlvTree(parsed.tags);

  // CRC-16 Badge Bar
  if (parsed.validCrc) {
    emvcoCrcBar.appendChild(makeBadge('CRC-16 VALID', 'valid'));
  } else {
    emvcoCrcBar.appendChild(makeBadge('CRC-16 INVALID', 'invalid'));
  }
  emvcoCrcBar.appendChild(
    makeBadge(`Declared: ${parsed.declaredCrc ?? 'MISSING'}`, parsed.validCrc ? 'neutral' : 'invalid'),
  );
  emvcoCrcBar.appendChild(
    makeBadge(`Computed: ${parsed.computedCrc ?? 'N/A'}`, 'neutral'),
  );

  // Warnings
  for (const w of parsed.warnings) {
    emvcoWarnings.appendChild(makeAlert(w, 'warn'));
  }

  // Summary strip
  const s = parsed.summary || {};
  const summaryPairs = [
    ['Scheme', s.scheme ?? 'Standard EMVCo'],
    ['Initiation', s.initiationMethod ?? '—'],
    ['Merchant', s.merchantName ?? '—'],
    ['Amount', s.amount ? `${s.amount} ${s.currency ?? ''}`.trim() : '—'],
    ['Country / City', [s.countryCode, s.merchantCity].filter(Boolean).join(' · ') || '—'],
    ['Bill / Purpose', [s.billNumber, s.purpose].filter(Boolean).join(' — ') || '—'],
  ];
  for (const [label, val] of summaryPairs) {
    emvcoSummary.appendChild(makeMetric(label, val));
  }

  if (parsed.tags.length === 0) {
    emvcoTableBody.appendChild(makeEmptyRow(4, 'No valid TLV tags found.'));
    emvcoEditTbody.appendChild(makeEmptyRow(3, 'No editable tags available.'));
  } else {
    appendTlvRows(emvcoTableBody, parsed.tags, 0);
    appendEditableLeafRows(emvcoEditTbody, state.emvcoParsedTags, '');
  }
}

function renderQrPreviewFromSvg(svgString, version, size) {
  if (state.emvcoPreviewObjectUrl) {
    URL.revokeObjectURL(state.emvcoPreviewObjectUrl);
    state.emvcoPreviewObjectUrl = null;
  }
  const blob = new Blob([svgString], { type: 'image/svg+xml;charset=utf-8' });
  const objectUrl = URL.createObjectURL(blob);
  state.emvcoPreviewObjectUrl = objectUrl;
  state.emvcoLastSvg = svgString;

  const img = el('img', {
    src: objectUrl,
    alt: 'Generated scannable EMVCo QR Code',
    width: '196',
    height: '196',
  });
  emvcoQrPreview.replaceChildren(img);
  emvcoQrMeta.textContent = `QR Version ${version} (${size}×${size} modules) · ECC Level M`;
  emvcoDownloadSvgBtn.disabled = false;
  emvcoDownloadPngBtn.disabled = false;
}

emvcoRebuildBtn.addEventListener('click', () => {
  emvcoBuilderFeedback.replaceChildren();
  if (!state.license.isPro) {
    openLicenseModal();
    return;
  }
  if (!state.emvcoParsedTags.length) {
    emvcoBuilderFeedback.appendChild(makeAlert('Parse an EMVCo QR payload first.', 'warn'));
    return;
  }

  try {
    const rebuilt = buildEmvcoQr(state.emvcoParsedTags);
    state.emvcoRebuiltString = rebuilt;
    emvcoRebuiltOutput.value = rebuilt;
    emvcoCopyRebuiltBtn.disabled = false;

    const qr = generateQrSvg(rebuilt, { margin: 4, moduleSize: 5 });
    renderQrPreviewFromSvg(qr.svg, qr.version, qr.size);
    emvcoBuilderFeedback.appendChild(
      makeAlert(`Rebuilt successfully with valid CRC-16 (${rebuilt.slice(-4)}).`, 'success'),
    );
  } catch (err) {
    emvcoBuilderFeedback.appendChild(makeAlert(err?.message ?? 'Failed to rebuild EMVCo QR.', 'error'));
  }
});

emvcoCopyRebuiltBtn.addEventListener('click', () => {
  copyTextToClipboard(state.emvcoRebuiltString, emvcoCopyRebuiltBtn, 'Copy Fixed String');
});

emvcoDownloadSvgBtn.addEventListener('click', () => {
  if (!state.emvcoLastSvg) return;
  const blob = new Blob([state.emvcoLastSvg], { type: 'image/svg+xml;charset=utf-8' });
  downloadBlob(blob, 'vela-paylens-emvco-qr.svg');
});

emvcoDownloadPngBtn.addEventListener('click', () => {
  if (!state.emvcoLastSvg) return;
  const svgBlob = new Blob([state.emvcoLastSvg], { type: 'image/svg+xml;charset=utf-8' });
  const url = URL.createObjectURL(svgBlob);
  const img = new Image();
  img.onload = () => {
    const canvas = document.createElement('canvas');
    canvas.width = 512;
    canvas.height = 512;
    const ctx = canvas.getContext('2d');
    if (ctx) {
      ctx.fillStyle = '#ffffff';
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.imageSmoothingEnabled = false;
      ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
      canvas.toBlob((pngBlob) => {
        if (pngBlob) downloadBlob(pngBlob, 'vela-paylens-emvco-qr.png');
        URL.revokeObjectURL(url);
      }, 'image/png');
    } else {
      URL.revokeObjectURL(url);
    }
  };
  img.onerror = () => URL.revokeObjectURL(url);
  img.src = url;
});

emvcoInput.addEventListener('input', renderEmvco);
document.getElementById('emvco-sample-vietqr').addEventListener('click', () => {
  emvcoInput.value = SAMPLE_VIETQR;
  renderEmvco();
});
document.getElementById('emvco-sample-emvco').addEventListener('click', () => {
  emvcoInput.value = SAMPLE_EMVCO_PIX;
  renderEmvco();
});
document.getElementById('emvco-clear').addEventListener('click', () => {
  emvcoInput.value = '';
  renderEmvco();
});

// ---------------------------------------------------------------------------
// TAB 2: ISO 8583
// ---------------------------------------------------------------------------

const iso8583Input = document.getElementById('iso8583-input');
const iso8583Warnings = document.getElementById('iso8583-warnings');
const iso8583Summary = document.getElementById('iso8583-summary');
const iso8583TableBody = document.getElementById('iso8583-table-body');

function renderIso8583() {
  const raw = iso8583Input.value.trim();
  iso8583Warnings.replaceChildren();
  iso8583Summary.replaceChildren();
  iso8583TableBody.replaceChildren();

  if (!raw) {
    iso8583TableBody.appendChild(makeEmptyRow(6, 'Paste an ASCII/Hex ISO 8583 message or load Sample 0200 / 0210.'));
    return;
  }

  try {
    const parsed = parseIso8583(raw, { maskPanField: state.maskPan });

    for (const w of parsed.warnings) {
      iso8583Warnings.appendChild(makeAlert(w, 'warn'));
    }

    iso8583Summary.appendChild(makeMetric('MTI', `${parsed.mti} — ${parsed.mtiInfo.description}`));
    iso8583Summary.appendChild(makeMetric('ISO Version', parsed.mtiInfo.version));
    iso8583Summary.appendChild(makeMetric('Primary Bitmap', parsed.primaryBitmap));
    iso8583Summary.appendChild(makeMetric('Secondary Bitmap', parsed.secondaryBitmap ?? 'None'));
    iso8583Summary.appendChild(makeMetric('Active Bits', parsed.activeBits.join(', ') || 'None'));

    if (parsed.fields.length === 0) {
      iso8583TableBody.appendChild(makeEmptyRow(6, 'No data elements decoded.'));
      return;
    }

    for (const f of parsed.fields) {
      const noteCell = el('td');
      if (f.masked) {
        noteCell.appendChild(makeBadge('PCI Masked', 'valid'));
      }
      if (f.meaning) {
        if (f.masked) noteCell.appendChild(document.createTextNode(' '));
        noteCell.appendChild(makeBadge(f.meaning, f.value === '00' ? 'valid' : 'neutral'));
      }

      iso8583TableBody.appendChild(
        el('tr', {}, [
          el('td', { className: 'cell-tag', textContent: `DE ${f.bit}` }),
          el('td', { textContent: f.name }),
          el('td', { className: 'cell-mono', textContent: f.format }),
          el('td', { className: 'cell-mono', textContent: String(f.length) }),
          el('td', { className: 'cell-mono', textContent: f.value }),
          noteCell,
        ]),
      );
    }
  } catch (err) {
    iso8583Warnings.appendChild(makeAlert(err?.message ?? 'Invalid ISO 8583 message.', 'error'));
    iso8583TableBody.appendChild(makeEmptyRow(6, 'Fix the ISO 8583 input to inspect Data Elements.'));
  }
}

iso8583Input.addEventListener('input', renderIso8583);
document.getElementById('iso8583-sample-0200').addEventListener('click', () => {
  iso8583Input.value = SAMPLE_ISO_0200;
  renderIso8583();
});
document.getElementById('iso8583-sample-0210').addEventListener('click', () => {
  iso8583Input.value = SAMPLE_ISO_0210;
  renderIso8583();
});
document.getElementById('iso8583-clear').addEventListener('click', () => {
  iso8583Input.value = '';
  renderIso8583();
});

// ---------------------------------------------------------------------------
// TAB 3: ISO 20022 XML
// ---------------------------------------------------------------------------

const iso20022Input = document.getElementById('iso20022-input');
const iso20022Errors = document.getElementById('iso20022-errors');
const iso20022Summary = document.getElementById('iso20022-summary');
const iso20022TableBody = document.getElementById('iso20022-table-body');

function formatPartyText(party) {
  if (!party) return '—';
  const parts = [
    party.name,
    party.iban ? `Acct: ${state.maskPan ? maskSensitiveText(party.iban) : party.iban}` : null,
    party.bic ? `BIC: ${party.bic}` : null,
  ].filter(Boolean);
  return parts.length ? parts.join(' | ') : '—';
}

function renderIso20022() {
  const raw = iso20022Input.value.trim();
  iso20022Errors.replaceChildren();
  iso20022Summary.replaceChildren();
  iso20022TableBody.replaceChildren();

  if (!raw) {
    iso20022TableBody.appendChild(makeEmptyRow(5, 'Paste a pain.001 / pacs.008 / camt.053 XML document or load a sample.'));
    return;
  }

  const parsed = parseIso20022Xml(raw);
  if (!parsed.valid) {
    for (const err of parsed.errors) {
      iso20022Errors.appendChild(makeAlert(err, 'error'));
    }
    iso20022TableBody.appendChild(makeEmptyRow(5, 'Malformed XML document.'));
    return;
  }

  const hdr = parsed.groupHeader || {};
  iso20022Summary.appendChild(makeMetric('Message Type', parsed.messageVersion ?? parsed.messageType ?? parsed.rootTag ?? 'Unknown'));
  iso20022Summary.appendChild(makeMetric('GrpHdr MsgId', hdr.msgId ?? '—'));
  iso20022Summary.appendChild(makeMetric('Creation Time', hdr.creDtTm ?? '—'));
  iso20022Summary.appendChild(makeMetric('NbOfTxs', hdr.nbOfTxs ?? String(parsed.transactions.length)));
  iso20022Summary.appendChild(makeMetric('CtrlSum', hdr.ctrlSum ?? '—'));

  if (parsed.transactions.length === 0) {
    iso20022TableBody.appendChild(makeEmptyRow(5, 'Valid ISO 20022 XML, but no payment transaction entries found.'));
    return;
  }

  for (const tx of parsed.transactions) {
    const idText = [tx.endToEndId, tx.txId].filter(Boolean).join(' / ') || '—';
    const amtText = [tx.amount, tx.currency].filter(Boolean).join(' ') || '—';
    const remText = tx.remittance
      ? state.maskPan ? maskSensitiveText(tx.remittance) : tx.remittance
      : '—';

    iso20022TableBody.appendChild(
      el('tr', {}, [
        el('td', { className: 'cell-mono', textContent: idText }),
        el('td', { className: 'cell-mono', textContent: amtText }),
        el('td', { textContent: formatPartyText(tx.debtor) }),
        el('td', { textContent: formatPartyText(tx.creditor) }),
        el('td', { textContent: remText }),
      ]),
    );
  }
}

iso20022Input.addEventListener('input', renderIso20022);
document.getElementById('iso20022-sample-pain001').addEventListener('click', () => {
  iso20022Input.value = SAMPLE_PAIN_001;
  renderIso20022();
});
document.getElementById('iso20022-sample-pacs008').addEventListener('click', () => {
  iso20022Input.value = SAMPLE_PACS_008;
  renderIso20022();
});
document.getElementById('iso20022-clear').addEventListener('click', () => {
  iso20022Input.value = '';
  renderIso20022();
});

// ---------------------------------------------------------------------------
// TAB 4: Webhook HMAC
// ---------------------------------------------------------------------------

const hmacMode = document.getElementById('hmac-mode');
const hmacAlgorithm = document.getElementById('hmac-algorithm');
const hmacEncoding = document.getElementById('hmac-encoding');
const hmacTimestamp = document.getElementById('hmac-timestamp');
const hmacWebhookId = document.getElementById('hmac-webhook-id');
const hmacPayload = document.getElementById('hmac-payload');
const hmacSecret = document.getElementById('hmac-secret');
const hmacSignature = document.getElementById('hmac-signature');
const hmacComputeBtn = document.getElementById('hmac-compute-btn');
const hmacCopyBtn = document.getElementById('hmac-copy-btn');
const hmacResultBox = document.getElementById('hmac-result-box');

function base64ToUint8(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function runHmac() {
  hmacResultBox.replaceChildren();
  const mode = hmacMode.value;
  const algorithm = hmacAlgorithm.value;
  const encoding = hmacEncoding.value;
  const payload = hmacPayload.value;
  const secret = hmacSecret.value;
  const signature = hmacSignature.value.trim();
  const timestamp = hmacTimestamp.value.trim();
  const webhookId = hmacWebhookId.value.trim();

  if (!secret) {
    hmacResultBox.appendChild(makeAlert('Enter a signing secret to compute or verify an HMAC digest.', 'warn'));
    return;
  }

  try {
    let computedDigest = '';
    let verified = null;
    let effectiveAlg = algorithm;
    let effectiveEnc = encoding;

    if (signature) {
      const res = await verifyHmac({
        payload,
        secret,
        signature,
        algorithm,
        encoding,
        mode,
        timestamp,
        webhookId,
      });
      computedDigest = res.computed ?? '';
      verified = res.valid;
      effectiveAlg = res.algorithm;
      effectiveEnc = res.encoding;
    } else if (mode === 'stripe') {
      effectiveAlg = 'SHA-256';
      effectiveEnc = 'hex';
      const signedPayload = timestamp ? `${timestamp}.${payload}` : payload;
      computedDigest = await computeHmac(signedPayload, secret, 'SHA-256', 'hex');
    } else if (mode === 'polar') {
      effectiveEnc = encoding === 'hex' ? 'base64' : encoding;
      const keyMaterial = secret.startsWith('whsec_') ? base64ToUint8(secret.slice(6)) : secret;
      const signedPayload = webhookId
        ? `${webhookId}.${timestamp}.${payload}`
        : timestamp
          ? `${timestamp}.${payload}`
          : payload;
      computedDigest = await computeHmac(signedPayload, keyMaterial, algorithm, effectiveEnc);
    } else {
      computedDigest = await computeHmac(payload, secret, algorithm, encoding);
    }

    state.hmacLastDigest = computedDigest;
    hmacCopyBtn.disabled = !computedDigest;

    const statusRow = el('div', { className: 'btn-row', style: 'margin-bottom: 10px;' });
    statusRow.appendChild(makeBadge(`Mode: ${mode.toUpperCase()}`, 'neutral'));
    statusRow.appendChild(makeBadge(`${effectiveAlg} · ${effectiveEnc}`, 'neutral'));
    if (verified === true) {
      statusRow.appendChild(makeBadge('SIGNATURE VALID (Constant-Time)', 'valid'));
    } else if (verified === false) {
      statusRow.appendChild(makeBadge('SIGNATURE INVALID', 'invalid'));
    } else {
      statusRow.appendChild(makeBadge('COMPUTED (No signature provided to verify)', 'neutral'));
    }

    hmacResultBox.appendChild(statusRow);
    hmacResultBox.appendChild(makeMetric('Computed Digest', computedDigest));
  } catch (err) {
    hmacResultBox.appendChild(makeAlert(err?.message ?? 'HMAC computation failed.', 'error'));
  }
}

hmacComputeBtn.addEventListener('click', runHmac);
hmacCopyBtn.addEventListener('click', () => {
  copyTextToClipboard(state.hmacLastDigest, hmacCopyBtn, 'Copy Computed Digest');
});

document.getElementById('hmac-sample-stripe').addEventListener('click', async () => {
  const ts = '1700000000';
  const body = '{"id":"evt_123","type":"checkout.session.completed","amount_total":1900}';
  const sec = 'whsec_test_stripe_secret';
  const sigHex = await computeHmac(`${ts}.${body}`, sec, 'SHA-256', 'hex');

  hmacMode.value = 'stripe';
  hmacAlgorithm.value = 'SHA-256';
  hmacEncoding.value = 'hex';
  hmacTimestamp.value = ts;
  hmacWebhookId.value = '';
  hmacPayload.value = body;
  hmacSecret.value = sec;
  hmacSignature.value = `t=${ts},v1=${sigHex}`;
  await runHmac();
});

document.getElementById('hmac-sample-polar').addEventListener('click', async () => {
  const rawBytes = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
  let bin = '';
  for (const b of rawBytes) bin += String.fromCharCode(b);
  const secretB64 = btoa(bin);
  const sec = `whsec_${secretB64}`;
  const whId = 'msg_20261219_abc';
  const ts = '1700000000';
  const body = '{"type":"order.created","data":{"id":"ord_1"}}';
  const sigB64 = await computeHmac(`${whId}.${ts}.${body}`, rawBytes, 'SHA-256', 'base64');

  hmacMode.value = 'polar';
  hmacAlgorithm.value = 'SHA-256';
  hmacEncoding.value = 'base64';
  hmacTimestamp.value = ts;
  hmacWebhookId.value = whId;
  hmacPayload.value = body;
  hmacSecret.value = sec;
  hmacSignature.value = `v1,${sigB64}`;
  await runHmac();
});

document.getElementById('hmac-clear').addEventListener('click', () => {
  hmacPayload.value = '';
  hmacSecret.value = '';
  hmacSignature.value = '';
  hmacTimestamp.value = '';
  hmacWebhookId.value = '';
  hmacResultBox.replaceChildren();
  state.hmacLastDigest = '';
  hmacCopyBtn.disabled = true;
});

// ---------------------------------------------------------------------------
// TAB 5: Message Diff (Pro + Interactive Sample Preview)
// ---------------------------------------------------------------------------

const diffProtocol = document.getElementById('diff-protocol');
const diffInputA = document.getElementById('diff-input-a');
const diffInputB = document.getElementById('diff-input-b');
const diffRunBtn = document.getElementById('diff-run-btn');
const diffSummaryBadges = document.getElementById('diff-summary-badges');
const diffErrors = document.getElementById('diff-errors');
const diffTableBody = document.getElementById('diff-table-body');

function isSampleDiffInput(protocol, a, b) {
  if (protocol === 'emvco') {
    return a === SAMPLE_VIETQR && b === SAMPLE_VIETQR_MODIFIED;
  }
  return a === SAMPLE_ISO_0200 && b === SAMPLE_ISO_0210;
}

function renderDiff({ allowSamplePreview = false } = {}) {
  diffErrors.replaceChildren();
  diffSummaryBadges.replaceChildren();
  diffTableBody.replaceChildren();

  const protocol = diffProtocol.value;
  const a = diffInputA.value.trim();
  const b = diffInputB.value.trim();

  if (!a || !b) {
    diffTableBody.appendChild(makeEmptyRow(5, 'Enter both Payload A and Payload B or click "Load Sample Diff".'));
    return;
  }

  const isSample = isSampleDiffInput(protocol, a, b);
  if (!state.license.isPro && !(allowSamplePreview || isSample)) {
    diffErrors.appendChild(
      makeAlert('Custom side-by-side message diff is a Vela PayLens Pro feature. Load the sample diff to preview, or activate Pro.', 'info'),
    );
    openLicenseModal();
    return;
  }

  try {
    const result =
      protocol === 'iso8583'
        ? diffIso8583Messages(a, b, { maskPanField: state.maskPan })
        : diffEmvcoPayloads(a, b);

    const { summary, rows } = result;
    diffSummaryBadges.appendChild(makeBadge(`Changed: ${summary.changed}`, 'warn'));
    diffSummaryBadges.appendChild(makeBadge(`Added: ${summary.added}`, 'valid'));
    diffSummaryBadges.appendChild(makeBadge(`Removed: ${summary.removed}`, 'invalid'));
    diffSummaryBadges.appendChild(makeBadge(`Same: ${summary.same}`, 'neutral'));

    for (const row of rows) {
      const badgeVariant =
        row.status === 'changed'
          ? 'warn'
          : row.status === 'added'
            ? 'valid'
            : row.status === 'removed'
              ? 'invalid'
              : 'neutral';

      const valA = row.valueA === null ? '—' : state.maskPan ? maskSensitiveText(row.valueA) : row.valueA;
      const valB = row.valueB === null ? '—' : state.maskPan ? maskSensitiveText(row.valueB) : row.valueB;

      diffTableBody.appendChild(
        el('tr', { className: `diff-${row.status}` }, [
          el('td', { className: 'cell-tag', textContent: row.path ?? row.field }),
          el('td', { textContent: row.label }),
          el('td', {}, [makeBadge(row.status.toUpperCase(), badgeVariant)]),
          el('td', { className: 'cell-mono', textContent: valA }),
          el('td', { className: 'cell-mono', textContent: valB }),
        ]),
      );
    }
  } catch (err) {
    diffErrors.appendChild(makeAlert(err?.message ?? 'Failed to diff payloads.', 'error'));
  }
}

document.getElementById('diff-load-sample').addEventListener('click', () => {
  if (diffProtocol.value === 'iso8583') {
    diffInputA.value = SAMPLE_ISO_0200;
    diffInputB.value = SAMPLE_ISO_0210;
  } else {
    diffInputA.value = SAMPLE_VIETQR;
    diffInputB.value = SAMPLE_VIETQR_MODIFIED;
  }
  renderDiff({ allowSamplePreview: true });
});

diffRunBtn.addEventListener('click', () => renderDiff());

// ---------------------------------------------------------------------------
// TAB 6: Batch Log Parser (Pro)
// ---------------------------------------------------------------------------

const batchProtocol = document.getElementById('batch-protocol');
const batchInput = document.getElementById('batch-input');
const batchParseBtn = document.getElementById('batch-parse-btn');
const batchExportCsvBtn = document.getElementById('batch-export-csv-btn');
const batchExportJsonBtn = document.getElementById('batch-export-json-btn');
const batchSummary = document.getElementById('batch-summary');
const batchTableBody = document.getElementById('batch-table-body');

function formatBatchRowSummary(row) {
  if (!row.ok) return row.error ?? 'Parse failed';
  const parts = [];
  for (const [k, v] of Object.entries(row.summary || {})) {
    if (v === null || v === undefined || v === '') continue;
    parts.push(`${k}=${v}`);
  }
  return parts.join(' · ') || 'Parsed OK';
}

function renderBatch() {
  if (!state.license.isPro) {
    openLicenseModal();
    return;
  }

  batchSummary.replaceChildren();
  batchTableBody.replaceChildren();

  const text = batchInput.value;
  const result = parseBatchLines(text, batchProtocol.value, { maskPanField: state.maskPan });
  state.batchLastResult = result;

  batchSummary.appendChild(makeMetric('Total Lines', String(result.total)));
  batchSummary.appendChild(makeMetric('Parsed OK', String(result.parsed)));
  batchSummary.appendChild(makeMetric('Failed', String(result.failed)));

  const hasRows = result.total > 0;
  batchExportCsvBtn.disabled = !hasRows;
  batchExportJsonBtn.disabled = !hasRows;

  if (!hasRows) {
    batchTableBody.appendChild(makeEmptyRow(4, 'Paste multi-line EMVCo QR or ISO 8583 payloads above.'));
    return;
  }

  for (const row of result.rows) {
    batchTableBody.appendChild(
      el('tr', {}, [
        el('td', { className: 'cell-mono', textContent: String(row.lineNumber) }),
        el('td', { className: 'cell-tag', textContent: row.protocol.toUpperCase() }),
        el('td', {}, [makeBadge(row.ok ? 'PARSED' : 'ERROR', row.ok ? 'valid' : 'invalid')]),
        el('td', { className: 'cell-mono', textContent: formatBatchRowSummary(row) }),
      ]),
    );
  }
}

document.getElementById('batch-load-sample').addEventListener('click', () => {
  batchProtocol.value = 'auto';
  batchInput.value = SAMPLE_BATCH_LOG;
  if (state.license.isPro) {
    renderBatch();
  }
});

batchParseBtn.addEventListener('click', renderBatch);

batchExportCsvBtn.addEventListener('click', () => {
  if (!state.license.isPro || !state.batchLastResult) return;
  const csv = exportBatchCsv(state.batchLastResult);
  downloadBlob(new Blob([csv], { type: 'text/csv;charset=utf-8' }), 'vela-paylens-batch-masked.csv');
});

batchExportJsonBtn.addEventListener('click', () => {
  if (!state.license.isPro || !state.batchLastResult) return;
  const json = exportBatchJson(state.batchLastResult);
  downloadBlob(new Blob([json], { type: 'application/json;charset=utf-8' }), 'vela-paylens-batch-masked.json');
});

// ---------------------------------------------------------------------------
// Global Controls & License Modal Events
// ---------------------------------------------------------------------------

pciMaskToggle.addEventListener('change', () => {
  state.maskPan = pciMaskToggle.checked;
  renderEmvco();
  renderIso8583();
  renderIso20022();
  if (diffInputA.value.trim() && diffInputB.value.trim()) {
    renderDiff({ allowSamplePreview: isSampleDiffInput(diffProtocol.value, diffInputA.value.trim(), diffInputB.value.trim()) });
  }
  if (state.license.isPro && state.batchLastResult) {
    renderBatch();
  }
});

openLicenseModalBtn.addEventListener('click', openLicenseModal);
closeLicenseModalBtn.addEventListener('click', closeLicenseModal);
licenseModal.addEventListener('click', (e) => {
  if (e.target === licenseModal) closeLicenseModal();
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && !licenseModal.classList.contains('hidden')) {
    closeLicenseModal();
  }
});

for (const trigger of document.querySelectorAll('[data-open-license]')) {
  trigger.addEventListener('click', openLicenseModal);
}

activateLicenseBtn.addEventListener('click', async () => {
  const key = licenseKeyInput.value.trim();
  activateLicenseBtn.disabled = true;
  activateLicenseBtn.textContent = 'Verifying...';
  licenseModalFeedback.replaceChildren();

  try {
    const nextState = await verifyAndActivateLicense(key);
    state.license = nextState;
    updateLicenseUI();
    renderLicenseFeedback(nextState.status);
  } finally {
    activateLicenseBtn.disabled = false;
    activateLicenseBtn.textContent = 'Activate License';
  }
});

deactivateLicenseBtn.addEventListener('click', async () => {
  state.license = await clearLicense();
  licenseKeyInput.value = '';
  updateLicenseUI();
  licenseModalFeedback.replaceChildren(
    makeAlert('Pro license cleared from localStorage. Returned to Free Workbench.', 'info'),
  );
});

// ---------------------------------------------------------------------------
// Service Worker Registration & Initial Hydration
// ---------------------------------------------------------------------------

if ('serviceWorker' in navigator) {
  window.addEventListener('load', () => {
    navigator.serviceWorker.register('./sw.js').catch(() => {
      // Ignore SW registration failure on unsupported/file:// origins
    });
  });
}

async function init() {
  state.license = await getLicenseState();
  updateLicenseUI();

  // Preload interactive default samples for immediate value on first paint
  emvcoInput.value = SAMPLE_VIETQR;
  renderEmvco();

  iso8583Input.value = SAMPLE_ISO_0200;
  renderIso8583();

  iso20022Input.value = SAMPLE_PAIN_001;
  renderIso20022();

  diffInputA.value = SAMPLE_VIETQR;
  diffInputB.value = SAMPLE_VIETQR_MODIFIED;
  renderDiff({ allowSamplePreview: true });

  batchTableBody.replaceChildren(
    makeEmptyRow(4, 'Click "Load Sample Log" or paste multi-line payment messages above.'),
  );
}

init();
