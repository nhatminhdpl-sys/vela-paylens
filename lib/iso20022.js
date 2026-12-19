/**
 * ISO 20022 XML Financial Message Parser (pain.001, pacs.008, camt.053, pacs.002, etc.).
 * Pure JS stack-based XML parser — works identically in Node 18+ and browsers without DOMParser.
 * Zero-dependency ES module.
 */

const ROOT_CHILD_TO_MSG_TYPE = {
  CstmrCdtTrfInitn: 'pain.001',
  CstmrPmtStsRpt: 'pain.002',
  CstmrDrctDbtInitn: 'pain.008',
  FIToFIPmtStsRpt: 'pacs.002',
  FIToFICstmrCdtTrf: 'pacs.008',
  FinInstnCdtTrf: 'pacs.009',
  BkToCstmrAcctRpt: 'camt.052',
  BkToCstmrStmt: 'camt.053',
  BkToCstmrDbtCdtNtfctn: 'camt.054',
};

function decodeXmlEntities(str) {
  return str.replace(/&(#x[0-9a-fA-F]+|#\d+|amp|lt|gt|quot|apos);/g, (full, entity) => {
    switch (entity) {
      case 'amp':
        return '&';
      case 'lt':
        return '<';
      case 'gt':
        return '>';
      case 'quot':
        return '"';
      case 'apos':
        return "'";
      default:
        if (entity.startsWith('#x')) {
          const cp = Number.parseInt(entity.slice(2), 16);
          return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : full;
        }
        if (entity.startsWith('#')) {
          const cp = Number.parseInt(entity.slice(1), 10);
          return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : full;
        }
        return full;
    }
  });
}

function stripPrefix(tagName) {
  const idx = tagName.indexOf(':');
  return idx === -1 ? tagName : tagName.slice(idx + 1);
}

function parseAttributes(attrString, errors) {
  const attrs = {};
  if (!attrString || !attrString.trim()) return attrs;

  const attrRegex = /([A-Za-z_][\w:.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
  let lastIndex = 0;
  let match;

  while ((match = attrRegex.exec(attrString)) !== null) {
    const gap = attrString.slice(lastIndex, match.index).trim();
    if (gap.length > 0) {
      errors.push(`Malformed attribute syntax near "${gap}"`);
    }
    const name = match[1];
    const val = decodeXmlEntities(match[2] ?? match[3] ?? '');
    attrs[name] = val;
    lastIndex = attrRegex.lastIndex;
  }

  const trailing = attrString.slice(lastIndex).trim();
  if (trailing.length > 0) {
    errors.push(`Malformed attribute syntax near "${trailing}"`);
  }

  return attrs;
}

/**
 * Minimal strict stack-based XML parser.
 * @param {string} xml
 */
function parseXmlTree(xml) {
  const errors = [];
  if (typeof xml !== 'string' || xml.trim().length === 0) {
    return { root: null, errors: ['Empty XML input'] };
  }

  const stack = [];
  let root = null;
  let pos = 0;
  const len = xml.length;

  while (pos < len) {
    const lt = xml.indexOf('<', pos);
    if (lt === -1) {
      const trailingText = xml.slice(pos).trim();
      if (trailingText.length > 0) {
        if (stack.length > 0) {
          stack[stack.length - 1].text += decodeXmlEntities(xml.slice(pos));
        } else {
          errors.push(`Unexpected text outside root element: "${trailingText.slice(0, 40)}"`);
        }
      }
      break;
    }

    if (lt > pos) {
      const chunk = xml.slice(pos, lt);
      if (stack.length > 0) {
        stack[stack.length - 1].text += decodeXmlEntities(chunk);
      } else if (chunk.trim().length > 0) {
        errors.push(`Unexpected text before root element: "${chunk.trim().slice(0, 40)}"`);
      }
    }

    // Comment <!-- ... -->
    if (xml.startsWith('<!--', lt)) {
      const end = xml.indexOf('-->', lt + 4);
      if (end === -1) {
        errors.push('Unterminated XML comment');
        break;
      }
      pos = end + 3;
      continue;
    }

    // CDATA <![CDATA[ ... ]]>
    if (xml.startsWith('<![CDATA[', lt)) {
      const end = xml.indexOf(']]>', lt + 9);
      if (end === -1) {
        errors.push('Unterminated CDATA section');
        break;
      }
      if (stack.length > 0) {
        stack[stack.length - 1].text += xml.slice(lt + 9, end);
      }
      pos = end + 3;
      continue;
    }

    // Processing instruction <?...?>
    if (xml.startsWith('<?', lt)) {
      const end = xml.indexOf('?>', lt + 2);
      if (end === -1) {
        errors.push('Unterminated processing instruction');
        break;
      }
      pos = end + 2;
      continue;
    }

    // DOCTYPE <!DOCTYPE ...>
    if (xml.startsWith('<!DOCTYPE', lt)) {
      const end = xml.indexOf('>', lt + 9);
      if (end === -1) {
        errors.push('Unterminated DOCTYPE declaration');
        break;
      }
      pos = end + 1;
      continue;
    }

    const gt = xml.indexOf('>', lt + 1);
    if (gt === -1) {
      errors.push(`Unterminated tag starting at offset ${lt}`);
      break;
    }

    const rawTag = xml.slice(lt + 1, gt).trim();
    if (rawTag.length === 0) {
      errors.push(`Empty tag "<>" at offset ${lt}`);
      pos = gt + 1;
      continue;
    }

    // Closing tag </Name>
    if (rawTag.startsWith('/')) {
      const closeName = rawTag.slice(1).trim();
      if (stack.length === 0) {
        errors.push(`Unexpected closing tag </${closeName}> with no open element`);
      } else {
        const top = stack.pop();
        if (top.rawName !== closeName) {
          errors.push(`Mismatched closing tag: expected </${top.rawName}>, found </${closeName}>`);
        }
      }
      pos = gt + 1;
      continue;
    }

    // Opening or self-closing tag
    const selfClosing = rawTag.endsWith('/');
    const tagBody = selfClosing ? rawTag.slice(0, -1).trim() : rawTag;
    const spaceIdx = tagBody.search(/\s/);
    const rawName = spaceIdx === -1 ? tagBody : tagBody.slice(0, spaceIdx);
    const attrPart = spaceIdx === -1 ? '' : tagBody.slice(spaceIdx + 1);

    if (!/^[A-Za-z_][\w:.-]*$/.test(rawName)) {
      errors.push(`Invalid XML tag name "${rawName}"`);
      pos = gt + 1;
      continue;
    }

    const node = {
      rawName,
      name: stripPrefix(rawName),
      attrs: parseAttributes(attrPart, errors),
      text: '',
      children: [],
    };

    if (stack.length === 0) {
      if (root !== null) {
        errors.push(`Multiple root elements found: <${rawName}>`);
      } else {
        root = node;
      }
    } else {
      stack[stack.length - 1].children.push(node);
    }

    if (!selfClosing) {
      stack.push(node);
    }

    pos = gt + 1;
  }

  if (stack.length > 0) {
    for (let i = stack.length - 1; i >= 0; i -= 1) {
      errors.push(`Unclosed XML tag <${stack[i].rawName}>`);
    }
  }

  if (!root && errors.length === 0) {
    errors.push('No root XML element found');
  }

  return { root, errors };
}

function findChild(node, name) {
  if (!node) return null;
  return node.children.find((c) => c.name === name) ?? null;
}

function findChildren(node, name) {
  if (!node) return [];
  return node.children.filter((c) => c.name === name);
}

function getPathNode(node, path) {
  let cur = node;
  for (const part of path) {
    if (!cur) return null;
    cur = findChild(cur, part);
  }
  return cur;
}

function getPathText(node, path) {
  const found = getPathNode(node, path);
  const text = found?.text?.trim();
  return text ? text : null;
}

function extractParty(container, partyTag, acctTag, agtTag) {
  const name = getPathText(container, [partyTag, 'Nm']);
  const iban =
    getPathText(container, [acctTag, 'Id', 'IBAN']) ??
    getPathText(container, [acctTag, 'Id', 'Othr', 'Id']);
  const bic =
    getPathText(container, [agtTag, 'FinInstnId', 'BICFI']) ??
    getPathText(container, [agtTag, 'FinInstnId', 'BIC']);

  return { name, iban, bic };
}

function extractAmount(txNode) {
  const amtNode =
    getPathNode(txNode, ['Amt', 'InstdAmt']) ??
    getPathNode(txNode, ['IntrBkSttlmAmt']) ??
    getPathNode(txNode, ['InstdAmt']) ??
    getPathNode(txNode, ['Amt']);

  if (!amtNode) return { amount: null, currency: null };
  return {
    amount: amtNode.text.trim() || null,
    currency: amtNode.attrs.Ccy ?? null,
  };
}

function extractRemittance(txNode) {
  const rmtInf = findChild(txNode, 'RmtInf');
  if (!rmtInf) return null;
  const ustrdNodes = findChildren(rmtInf, 'Ustrd');
  if (ustrdNodes.length === 0) return null;
  return ustrdNodes
    .map((n) => n.text.trim())
    .filter(Boolean)
    .join(' | ');
}

/**
 * Parses an ISO 20022 XML message and extracts message type, namespace,
 * Group Header (GrpHdr), and transaction entries.
 * @param {string} xmlString
 */
export function parseIso20022Xml(xmlString) {
  const { root, errors } = parseXmlTree(xmlString);

  if (errors.length > 0 || !root) {
    return {
      valid: false,
      errors,
      rootTag: root?.name ?? null,
      namespace: root?.attrs?.xmlns ?? null,
      messageType: null,
      messageVersion: null,
      groupHeader: null,
      transactions: [],
    };
  }

  const namespace = root.attrs.xmlns ?? null;
  const msgRoot = root.name === 'Document' ? root.children[0] ?? null : root;

  let messageVersion = null;
  let messageType = null;

  if (namespace) {
    const nsMatch = namespace.match(/\b((?:pain|pacs|camt|acmt|admi|auth|caaa|caad|caam|cain|camt|catm|catp|colr|fxtr|head|reda|remt|secl|seev|semt|sese|setr|tsin|tsmt|tsrv)\.\d{3})(?:\.\d{3}\.\d{2})?/i);
    if (nsMatch) {
      messageType = nsMatch[1].toLowerCase();
      messageVersion = nsMatch[0].toLowerCase();
    }
  }

  if (!messageType && msgRoot && ROOT_CHILD_TO_MSG_TYPE[msgRoot.name]) {
    messageType = ROOT_CHILD_TO_MSG_TYPE[msgRoot.name];
  }

  const grpHdrNode = findChild(msgRoot, 'GrpHdr');
  const groupHeader = grpHdrNode
    ? {
        msgId: getPathText(grpHdrNode, ['MsgId']),
        creDtTm: getPathText(grpHdrNode, ['CreDtTm']),
        nbOfTxs: getPathText(grpHdrNode, ['NbOfTxs']),
        ctrlSum: getPathText(grpHdrNode, ['CtrlSum']),
      }
    : null;

  const transactions = [];

  if (msgRoot) {
    // pain.001: PmtInf -> CdtTrfTxInf (Debtor lives on PmtInf)
    const pmtInfs = findChildren(msgRoot, 'PmtInf');
    for (const pmtInf of pmtInfs) {
      const pmtDebtor = extractParty(pmtInf, 'Dbtr', 'DbtrAcct', 'DbtrAgt');
      const txNodes = findChildren(pmtInf, 'CdtTrfTxInf');
      for (const tx of txNodes) {
        const { amount, currency } = extractAmount(tx);
        const txDebtor = extractParty(tx, 'Dbtr', 'DbtrAcct', 'DbtrAgt');
        const debtor = {
          name: txDebtor.name ?? pmtDebtor.name,
          iban: txDebtor.iban ?? pmtDebtor.iban,
          bic: txDebtor.bic ?? pmtDebtor.bic,
        };
        const creditor = extractParty(tx, 'Cdtr', 'CdtrAcct', 'CdtrAgt');

        transactions.push({
          endToEndId: getPathText(tx, ['PmtId', 'EndToEndId']),
          txId: getPathText(tx, ['PmtId', 'TxId']) ?? getPathText(tx, ['PmtId', 'InstrId']),
          amount,
          currency,
          debtor,
          creditor,
          remittance: extractRemittance(tx),
        });
      }
    }

    // pacs.008: Direct CdtTrfTxInf under FIToFICstmrCdtTrf
    const directTxs = findChildren(msgRoot, 'CdtTrfTxInf');
    for (const tx of directTxs) {
      const { amount, currency } = extractAmount(tx);
      transactions.push({
        endToEndId: getPathText(tx, ['PmtId', 'EndToEndId']),
        txId: getPathText(tx, ['PmtId', 'TxId']) ?? getPathText(tx, ['PmtId', 'UETR']),
        amount,
        currency,
        debtor: extractParty(tx, 'Dbtr', 'DbtrAcct', 'DbtrAgt'),
        creditor: extractParty(tx, 'Cdtr', 'CdtrAcct', 'CdtrAgt'),
        remittance: extractRemittance(tx),
      });
    }

    // pacs.002: TxInfAndSts
    const statusTxs = findChildren(msgRoot, 'TxInfAndSts');
    for (const tx of statusTxs) {
      const amtNode = getPathNode(tx, ['OrgnlTxRef', 'IntrBkSttlmAmt']) ?? getPathNode(tx, ['OrgnlTxRef', 'Amt', 'InstdAmt']);
      transactions.push({
        endToEndId: getPathText(tx, ['OrgnlEndToEndId']),
        txId: getPathText(tx, ['OrgnlTxId']),
        status: getPathText(tx, ['TxSts']),
        amount: amtNode?.text?.trim() ?? null,
        currency: amtNode?.attrs?.Ccy ?? null,
        debtor: extractParty(findChild(tx, 'OrgnlTxRef'), 'Dbtr', 'DbtrAcct', 'DbtrAgt'),
        creditor: extractParty(findChild(tx, 'OrgnlTxRef'), 'Cdtr', 'CdtrAcct', 'CdtrAgt'),
        remittance: extractRemittance(findChild(tx, 'OrgnlTxRef')),
      });
    }

    // camt.053: Stmt -> Ntry
    const stmts = findChildren(msgRoot, 'Stmt');
    for (const stmt of stmts) {
      const entries = findChildren(stmt, 'Ntry');
      for (const entry of entries) {
        const amtNode = findChild(entry, 'Amt');
        const txDtls = getPathNode(entry, ['NtryDtls', 'TxDtls']);
        const rltdPties = findChild(txDtls, 'RltdPties');
        const rltdAgts = findChild(txDtls, 'RltdAgts');
        transactions.push({
          endToEndId: getPathText(txDtls, ['Refs', 'EndToEndId']),
          txId: getPathText(txDtls, ['Refs', 'TxId']) ?? getPathText(entry, ['NtryRef']),
          amount: amtNode?.text?.trim() ?? null,
          currency: amtNode?.attrs?.Ccy ?? null,
          debtor: {
            name: getPathText(rltdPties, ['Dbtr', 'Nm']),
            iban: getPathText(rltdPties, ['DbtrAcct', 'Id', 'IBAN']),
            bic: getPathText(rltdAgts, ['DbtrAgt', 'FinInstnId', 'BICFI']),
          },
          creditor: {
            name: getPathText(rltdPties, ['Cdtr', 'Nm']),
            iban: getPathText(rltdPties, ['CdtrAcct', 'Id', 'IBAN']),
            bic: getPathText(rltdAgts, ['CdtrAgt', 'FinInstnId', 'BICFI']),
          },
          remittance: extractRemittance(txDtls),
        });
      }
    }
  }

  return {
    valid: true,
    errors: [],
    rootTag: root.name,
    namespace,
    messageType,
    messageVersion,
    groupHeader,
    transactions,
  };
}
