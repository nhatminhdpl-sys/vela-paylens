/**
 * Zero-Dependency Pure-JS QR Code SVG Generator (ISO/IEC 18004).
 * Byte mode, ECC Level M, Versions 1-10 (up to 213 UTF-8 bytes — covers EMVCo QR payloads).
 * Zero external CDN or npm library. Node 18+ & modern browsers.
 */

const textEncoder = new TextEncoder();

// ECC Level M block tables for Versions 1-10:
// totalCodewords, ecPerBlock, blocks: [count, dataCodewordsPerBlock][]
const VERSION_SPECS_M = {
  1: { total: 26, ecPerBlock: 10, groups: [[1, 16]], align: [] },
  2: { total: 44, ecPerBlock: 16, groups: [[1, 28]], align: [6, 18] },
  3: { total: 70, ecPerBlock: 26, groups: [[1, 44]], align: [6, 22] },
  4: { total: 100, ecPerBlock: 18, groups: [[2, 32]], align: [6, 26] },
  5: { total: 134, ecPerBlock: 24, groups: [[2, 43]], align: [6, 30] },
  6: { total: 172, ecPerBlock: 16, groups: [[4, 27]], align: [6, 34] },
  7: { total: 196, ecPerBlock: 18, groups: [[4, 31]], align: [6, 22, 38] },
  8: { total: 242, ecPerBlock: 22, groups: [[2, 38], [2, 39]], align: [6, 24, 42] },
  9: { total: 292, ecPerBlock: 22, groups: [[3, 36], [2, 37]], align: [6, 26, 46] },
  10: { total: 346, ecPerBlock: 26, groups: [[4, 43], [1, 44]], align: [6, 28, 50] },
};

// GF(256) lookup tables for primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) {
      x ^= 0x11d;
    }
  }
  for (let i = 255; i < 512; i += 1) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree) {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i += 1) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j += 1) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsComputeEc(data, ecCount) {
  const gen = rsGeneratorPoly(ecCount);
  const msg = new Uint8Array(data.length + ecCount);
  msg.set(data, 0);

  for (let i = 0; i < data.length; i += 1) {
    const coeff = msg[i];
    if (coeff !== 0) {
      for (let j = 0; j < gen.length; j += 1) {
        msg[i + j] ^= gfMul(gen[j], coeff);
      }
    }
  }
  return msg.slice(data.length);
}

function getDataCodewordCapacity(spec) {
  let sum = 0;
  for (const [count, dc] of spec.groups) {
    sum += count * dc;
  }
  return sum;
}

function selectVersion(byteLength) {
  for (let v = 1; v <= 10; v += 1) {
    const spec = VERSION_SPECS_M[v];
    const dataCap = getDataCodewordCapacity(spec);
    const countBits = v <= 9 ? 8 : 16;
    const headerBits = 4 + countBits;
    const maxBytes = Math.floor((dataCap * 8 - headerBits) / 8);
    if (byteLength <= maxBytes) {
      return v;
    }
  }
  throw new Error(
    `Payload length (${byteLength} bytes) exceeds QR Versions 1-10 ECC-M capacity (213 bytes)`,
  );
}

function encodeDataCodewords(bytes, version, dataCap) {
  const bitBuffer = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i -= 1) {
      bitBuffer.push((val >>> i) & 1);
    }
  };

  // Mode: Byte (0100)
  pushBits(0b0100, 4);

  // Character count indicator (8 bits for V1-9, 16 bits for V10+)
  const countBits = version <= 9 ? 8 : 16;
  pushBits(bytes.length, countBits);

  for (let i = 0; i < bytes.length; i += 1) {
    pushBits(bytes[i], 8);
  }

  const totalBits = dataCap * 8;
  const terminatorLen = Math.min(4, totalBits - bitBuffer.length);
  pushBits(0, terminatorLen);

  while (bitBuffer.length % 8 !== 0) {
    bitBuffer.push(0);
  }

  const codewords = [];
  for (let i = 0; i < bitBuffer.length; i += 8) {
    let byte = 0;
    for (let b = 0; b < 8; b += 1) {
      byte = (byte << 1) | bitBuffer[i + b];
    }
    codewords.push(byte);
  }

  const padBytes = [0xec, 0x11];
  let padIdx = 0;
  while (codewords.length < dataCap) {
    codewords.push(padBytes[padIdx % 2]);
    padIdx += 1;
  }

  return new Uint8Array(codewords);
}

function buildFinalMessageBits(dataCodewords, spec) {
  const dataBlocks = [];
  const ecBlocks = [];
  let offset = 0;

  for (const [count, dc] of spec.groups) {
    for (let i = 0; i < count; i += 1) {
      const block = dataCodewords.slice(offset, offset + dc);
      offset += dc;
      dataBlocks.push(block);
      ecBlocks.push(rsComputeEc(block, spec.ecPerBlock));
    }
  }

  const interleaved = [];
  const maxDataLen = Math.max(...dataBlocks.map((b) => b.length));
  for (let col = 0; col < maxDataLen; col += 1) {
    for (const block of dataBlocks) {
      if (col < block.length) interleaved.push(block[col]);
    }
  }
  for (let col = 0; col < spec.ecPerBlock; col += 1) {
    for (const ec of ecBlocks) {
      interleaved.push(ec[col]);
    }
  }

  const bits = [];
  for (const cw of interleaved) {
    for (let b = 7; b >= 0; b -= 1) {
      bits.push((cw >>> b) & 1);
    }
  }
  return bits;
}

function createMatrix(size) {
  return Array.from({ length: size }, () => new Int8Array(size).fill(-1));
}

function createBoolMatrix(size) {
  return Array.from({ length: size }, () => new Uint8Array(size));
}

function placeFinderPattern(modules, isFunction, topRow, leftCol) {
  const size = modules.length;
  for (let dr = -1; dr <= 7; dr += 1) {
    for (let dc = -1; dc <= 7; dc += 1) {
      const r = topRow + dr;
      const c = leftCol + dc;
      if (r < 0 || r >= size || c < 0 || c >= size) continue;
      const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
      const isBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
      const isCenter = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
      const dark = inOuter && (isBorder || isCenter);
      modules[r][c] = dark ? 1 : 0;
      isFunction[r][c] = 1;
    }
  }
}

function placeAlignmentPattern(modules, isFunction, centerRow, centerCol) {
  for (let dr = -2; dr <= 2; dr += 1) {
    for (let dc = -2; dc <= 2; dc += 1) {
      const dist = Math.max(Math.abs(dr), Math.abs(dc));
      const dark = dist === 2 || dist === 0;
      modules[centerRow + dr][centerCol + dc] = dark ? 1 : 0;
      isFunction[centerRow + dr][centerCol + dc] = 1;
    }
  }
}

function placeFunctionPatterns(modules, isFunction, version, spec) {
  const size = modules.length;

  // Three finder patterns + white separators
  placeFinderPattern(modules, isFunction, 0, 0);
  placeFinderPattern(modules, isFunction, 0, size - 7);
  placeFinderPattern(modules, isFunction, size - 7, 0);

  // Timing patterns
  for (let i = 8; i < size - 8; i += 1) {
    const bit = i % 2 === 0 ? 1 : 0;
    modules[6][i] = bit;
    isFunction[6][i] = 1;
    modules[i][6] = bit;
    isFunction[i][6] = 1;
  }

  // Alignment patterns (skip only the 3 finder corners; do NOT skip centers overlapping timing row/col 6 on Versions 7-10)
  const centers = spec.align;
  const last = centers.length - 1;
  for (let ri = 0; ri < centers.length; ri += 1) {
    for (let ci = 0; ci < centers.length; ci += 1) {
      if ((ri === 0 && ci === 0) || (ri === 0 && ci === last) || (ri === last && ci === 0)) {
        continue;
      }
      placeAlignmentPattern(modules, isFunction, centers[ri], centers[ci]);
    }
  }

  // Dark module
  modules[size - 8][8] = 1;
  isFunction[size - 8][8] = 1;

  // Reserve format info cells (will be written after masking)
  for (let i = 0; i <= 8; i += 1) {
    if (i !== 6) {
      isFunction[8][i] = 1;
      isFunction[i][8] = 1;
    }
  }
  for (let i = size - 8; i < size; i += 1) {
    isFunction[8][i] = 1;
    isFunction[i][8] = 1;
  }

  // Version info (Versions 7-10)
  if (version >= 7) {
    let rem = version;
    for (let i = 0; i < 12; i += 1) {
      rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
    }
    const versionBits = (version << 12) | rem;
    for (let i = 0; i < 18; i += 1) {
      const bit = (versionBits >>> i) & 1;
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      modules[b][a] = bit;
      isFunction[b][a] = 1;
      modules[a][b] = bit;
      isFunction[a][b] = 1;
    }
  }
}

function placeDataBits(modules, isFunction, bits) {
  const size = modules.length;
  let bitIdx = 0;
  let upward = true;

  for (let rightCol = size - 1; rightCol >= 1; rightCol -= 2) {
    if (rightCol === 6) rightCol -= 1; // Skip vertical timing column
    for (let step = 0; step < size; step += 1) {
      const r = upward ? size - 1 - step : step;
      for (let dc = 0; dc < 2; dc += 1) {
        const c = rightCol - dc;
        if (!isFunction[r][c]) {
          modules[r][c] = bitIdx < bits.length ? bits[bitIdx] : 0;
          bitIdx += 1;
        }
      }
    }
    upward = !upward;
  }
}

function maskCondition(maskPattern, r, c) {
  switch (maskPattern) {
    case 0:
      return (r + c) % 2 === 0;
    case 1:
      return r % 2 === 0;
    case 2:
      return c % 3 === 0;
    case 3:
      return (r + c) % 3 === 0;
    case 4:
      return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5:
      return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6:
      return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    case 7:
      return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
    default:
      return false;
  }
}

function writeFormatInfo(modules, maskPattern) {
  const size = modules.length;
  // ECC Level M = 00
  const data = (0b00 << 3) | maskPattern;
  let rem = data;
  for (let i = 0; i < 10; i += 1) {
    rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  }
  const formatBits = ((data << 10) | rem) ^ 0x5412;

  for (let i = 0; i < 15; i += 1) {
    const bit = (formatBits >>> i) & 1;

    // Vertical strip (near top-left & bottom-left)
    if (i < 6) {
      modules[i][8] = bit;
    } else if (i < 8) {
      modules[i + 1][8] = bit;
    } else {
      modules[size - 15 + i][8] = bit;
    }

    // Horizontal strip (near top-left & top-right)
    if (i < 8) {
      modules[8][size - 1 - i] = bit;
    } else if (i < 9) {
      modules[8][15 - i] = bit;
    } else {
      modules[8][14 - i] = bit;
    }
  }
}

function evaluatePenalty(modules) {
  const size = modules.length;
  let penalty = 0;

  // Rule 1: 5+ consecutive same-color modules in row/col
  for (let r = 0; r < size; r += 1) {
    let runColor = modules[r][0];
    let runLen = 1;
    for (let c = 1; c < size; c += 1) {
      if (modules[r][c] === runColor) {
        runLen += 1;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runColor = modules[r][c];
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
  }

  for (let c = 0; c < size; c += 1) {
    let runColor = modules[0][c];
    let runLen = 1;
    for (let r = 1; r < size; r += 1) {
      if (modules[r][c] === runColor) {
        runLen += 1;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runColor = modules[r][c];
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
  }

  // Rule 2: 2x2 blocks of same color
  for (let r = 0; r < size - 1; r += 1) {
    for (let c = 0; c < size - 1; c += 1) {
      const color = modules[r][c];
      if (
        modules[r][c + 1] === color &&
        modules[r + 1][c] === color &&
        modules[r + 1][c + 1] === color
      ) {
        penalty += 3;
      }
    }
  }

  // Rule 3: 1:1:3:1:1 finder-like patterns
  const matchPattern = (arr, start, pat) => {
    for (let i = 0; i < pat.length; i += 1) {
      if (arr[start + i] !== pat[i]) return false;
    }
    return true;
  };
  const pat1 = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0];
  const pat2 = [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1];

  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c <= size - 11; c += 1) {
      if (matchPattern(modules[r], c, pat1) || matchPattern(modules[r], c, pat2)) {
        penalty += 40;
      }
    }
  }
  const colArr = new Int8Array(size);
  for (let c = 0; c < size; c += 1) {
    for (let r = 0; r < size; r += 1) colArr[r] = modules[r][c];
    for (let r = 0; r <= size - 11; r += 1) {
      if (matchPattern(colArr, r, pat1) || matchPattern(colArr, r, pat2)) {
        penalty += 40;
      }
    }
  }

  // Rule 4: Dark/light ratio balance
  let darkCount = 0;
  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; c += 1) {
      if (modules[r][c] === 1) darkCount += 1;
    }
  }
  const total = size * size;
  const percent = (darkCount * 100) / total;
  const prevMultiple = Math.floor(Math.abs(percent - 50) / 5);
  penalty += prevMultiple * 10;

  return penalty;
}

function applyMaskClone(baseModules, isFunction, maskPattern) {
  const size = baseModules.length;
  const masked = baseModules.map((row) => new Int8Array(row));
  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; c += 1) {
      if (!isFunction[r][c] && maskCondition(maskPattern, r, c)) {
        masked[r][c] ^= 1;
      }
    }
  }
  writeFormatInfo(masked, maskPattern);
  return masked;
}

/**
 * Encodes a string into a QR Code boolean matrix (Byte mode, ECC Level M, Versions 1-10).
 * @param {string} text
 * @returns {{ version: number, size: number, modules: boolean[][] }}
 */
export function buildQrMatrix(text) {
  if (typeof text !== 'string' || text.length === 0) {
    throw new Error('QR payload text must be a non-empty string');
  }

  const bytes = textEncoder.encode(text);
  const version = selectVersion(bytes.length);
  const spec = VERSION_SPECS_M[version];
  const size = 17 + 4 * version;

  const dataCap = getDataCodewordCapacity(spec);
  const dataCodewords = encodeDataCodewords(bytes, version, dataCap);
  const bits = buildFinalMessageBits(dataCodewords, spec);

  const baseModules = createMatrix(size);
  const isFunction = createBoolMatrix(size);
  placeFunctionPatterns(baseModules, isFunction, version, spec);
  placeDataBits(baseModules, isFunction, bits);

  let bestMatrix = null;
  let bestPenalty = Infinity;

  for (let mask = 0; mask < 8; mask += 1) {
    const candidate = applyMaskClone(baseModules, isFunction, mask);
    const penalty = evaluatePenalty(candidate);
    if (penalty < bestPenalty) {
      bestPenalty = penalty;
      bestMatrix = candidate;
    }
  }

  const modules = bestMatrix.map((row) => Array.from(row, (v) => v === 1));
  return { version, size, modules };
}

/**
 * Generates a crisp, scannable QR Code SVG string with quiet zone (ECC Level M, Versions 1-10).
 * @param {string} text
 * @param {{ margin?: number, moduleSize?: number, darkColor?: string, lightColor?: string }} [options]
 * @returns {{ version: number, size: number, modules: boolean[][], svg: string }}
 */
export function generateQrSvg(
  text,
  { margin = 4, moduleSize = 4, darkColor = '#000000', lightColor = '#ffffff' } = {},
) {
  const { version, size, modules } = buildQrMatrix(text);
  const quiet = Math.max(0, Number.isFinite(margin) ? Math.floor(margin) : 4);
  const scale = Math.max(1, Number.isFinite(moduleSize) ? Math.floor(moduleSize) : 4);
  const totalModules = size + quiet * 2;
  const pixelSize = totalModules * scale;

  let pathData = '';
  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; c += 1) {
      if (modules[r][c]) {
        const x = c + quiet;
        const y = r + quiet;
        pathData += `M${x},${y}h1v1h-1z`;
      }
    }
  }

  const svg = [
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${totalModules} ${totalModules}" width="${pixelSize}" height="${pixelSize}" shape-rendering="crispEdges" role="img" aria-label="QR Code">`,
    `<rect width="${totalModules}" height="${totalModules}" fill="${lightColor}"/>`,
    `<path d="${pathData}" fill="${darkColor}"/>`,
    '</svg>',
  ].join('');

  return { version, size, modules, svg };
}
