(function (root) {
  "use strict";

  // ISO/IEC 18004 Versions 1..10, Error Correction Level M (0b00), Byte Mode (0b0100).
  const VERSION_SPECS = [
    null,
    { version: 1, size: 21, totalData: 16, ecPerBlock: 10, blocks: [[1, 16]], align: [] },
    { version: 2, size: 25, totalData: 28, ecPerBlock: 16, blocks: [[1, 28]], align: [6, 18] },
    { version: 3, size: 29, totalData: 44, ecPerBlock: 26, blocks: [[1, 44]], align: [6, 22] },
    { version: 4, size: 33, totalData: 64, ecPerBlock: 18, blocks: [[2, 32]], align: [6, 26] },
    { version: 5, size: 37, totalData: 86, ecPerBlock: 24, blocks: [[2, 43]], align: [6, 30] },
    { version: 6, size: 41, totalData: 108, ecPerBlock: 16, blocks: [[4, 27]], align: [6, 34] },
    { version: 7, size: 45, totalData: 124, ecPerBlock: 18, blocks: [[4, 31]], align: [6, 22, 38] },
    {
      version: 8,
      size: 49,
      totalData: 154,
      ecPerBlock: 22,
      blocks: [
        [2, 38],
        [2, 39],
      ],
      align: [6, 24, 42],
    },
    {
      version: 9,
      size: 53,
      totalData: 182,
      ecPerBlock: 22,
      blocks: [
        [3, 36],
        [2, 37],
      ],
      align: [6, 26, 46],
    },
    {
      version: 10,
      size: 57,
      totalData: 216,
      ecPerBlock: 26,
      blocks: [
        [4, 43],
        [1, 44],
      ],
      align: [6, 28, 50],
    },
  ];

  // GF(256) tables with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d)
  const GF_EXP = new Uint8Array(512);
  const GF_LOG = new Uint8Array(256);
  (function initGaloisField() {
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

  function rsGeneratorPoly(ecCount) {
    let poly = new Uint8Array([1]);
    for (let i = 0; i < ecCount; i += 1) {
      const next = new Uint8Array(poly.length + 1);
      const rootVal = GF_EXP[i];
      for (let j = 0; j < poly.length; j += 1) {
        next[j] ^= poly[j];
        next[j + 1] ^= gfMul(poly[j], rootVal);
      }
      poly = next;
    }
    return poly;
  }

  function rsComputeRemainder(data, ecCount) {
    const gen = rsGeneratorPoly(ecCount);
    const buf = new Uint8Array(data.length + ecCount);
    buf.set(data, 0);
    for (let i = 0; i < data.length; i += 1) {
      const factor = buf[i];
      if (factor !== 0) {
        for (let j = 0; j <= ecCount; j += 1) {
          buf[i + j] ^= gfMul(gen[j], factor);
        }
      }
    }
    return buf.slice(data.length);
  }

  function toUtf8Bytes(text) {
    if (typeof text !== "string") {
      throw new TypeError("QR payload must be a string");
    }
    if (typeof TextEncoder !== "undefined") {
      return new TextEncoder().encode(text);
    }
    const out = [];
    for (let i = 0; i < text.length; i += 1) {
      let cp = text.charCodeAt(i);
      if (cp < 0x80) {
        out.push(cp);
      } else if (cp < 0x800) {
        out.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
      } else {
        out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
      }
    }
    return new Uint8Array(out);
  }

  function selectVersion(byteLen) {
    for (let v = 1; v <= 10; v += 1) {
      const spec = VERSION_SPECS[v];
      const countBits = v <= 9 ? 8 : 16;
      const capBytes = Math.floor((spec.totalData * 8 - 4 - countBits) / 8);
      if (byteLen <= capBytes) {
        return spec;
      }
    }
    throw new RangeError("QR payload exceeds Version 10 ECC-M capacity (213 bytes)");
  }

  function buildDataCodewords(bytes, spec) {
    const bits = [];
    function pushBits(val, len) {
      for (let i = len - 1; i >= 0; i -= 1) {
        bits.push((val >>> i) & 1);
      }
    }

    // Mode indicator: Byte mode (0100)
    pushBits(0x4, 4);
    // Character count indicator
    pushBits(bytes.length, spec.version <= 9 ? 8 : 16);
    // Payload bytes
    for (let i = 0; i < bytes.length; i += 1) {
      pushBits(bytes[i], 8);
    }

    const totalDataBits = spec.totalData * 8;
    const terminatorLen = Math.min(4, totalDataBits - bits.length);
    for (let i = 0; i < terminatorLen; i += 1) {
      bits.push(0);
    }
    while (bits.length % 8 !== 0) {
      bits.push(0);
    }

    const codewords = new Uint8Array(spec.totalData);
    let byteIdx = 0;
    for (let i = 0; i < bits.length; i += 8) {
      let b = 0;
      for (let j = 0; j < 8; j += 1) {
        b = (b << 1) | bits[i + j];
      }
      codewords[byteIdx] = b;
      byteIdx += 1;
    }

    const padBytes = [0xec, 0x11];
    let padToggle = 0;
    while (byteIdx < spec.totalData) {
      codewords[byteIdx] = padBytes[padToggle];
      byteIdx += 1;
      padToggle ^= 1;
    }
    return codewords;
  }

  function interleaveBlocks(dataCodewords, spec) {
    const dataBlocks = [];
    const ecBlocks = [];
    let offset = 0;
    let maxDataLen = 0;

    for (let g = 0; g < spec.blocks.length; g += 1) {
      const count = spec.blocks[g][0];
      const len = spec.blocks[g][1];
      if (len > maxDataLen) maxDataLen = len;
      for (let b = 0; b < count; b += 1) {
        const chunk = dataCodewords.slice(offset, offset + len);
        offset += len;
        dataBlocks.push(chunk);
        ecBlocks.push(rsComputeRemainder(chunk, spec.ecPerBlock));
      }
    }

    const totalCodewords = spec.totalData + dataBlocks.length * spec.ecPerBlock;
    const finalBytes = new Uint8Array(totalCodewords);
    let pos = 0;

    for (let i = 0; i < maxDataLen; i += 1) {
      for (let b = 0; b < dataBlocks.length; b += 1) {
        if (i < dataBlocks[b].length) {
          finalBytes[pos] = dataBlocks[b][i];
          pos += 1;
        }
      }
    }
    for (let i = 0; i < spec.ecPerBlock; i += 1) {
      for (let b = 0; b < ecBlocks.length; b += 1) {
        finalBytes[pos] = ecBlocks[b][i];
        pos += 1;
      }
    }

    return finalBytes;
  }

  function computeFormatBits(maskPattern) {
    // Error correction level M = 0b00
    const data = (0b00 << 3) | (maskPattern & 0x7);
    let rem = data << 10;
    for (let i = 14; i >= 10; i -= 1) {
      if ((rem >>> i) & 1) {
        rem ^= 0x537 << (i - 10);
      }
    }
    return ((data << 10) | rem) ^ 0x5412;
  }

  function computeVersionBits(version) {
    let rem = version << 12;
    for (let i = 17; i >= 12; i -= 1) {
      if ((rem >>> i) & 1) {
        rem ^= 0x1f25 << (i - 12);
      }
    }
    return (version << 12) | rem;
  }

  function createFunctionMatrix(spec) {
    const size = spec.size;
    const modules = Array.from({ length: size }, () => new Uint8Array(size));
    const isFunc = Array.from({ length: size }, () => new Uint8Array(size));

    function setFunc(r, c, dark) {
      if (r >= 0 && r < size && c >= 0 && c < size) {
        modules[r][c] = dark ? 1 : 0;
        isFunc[r][c] = 1;
      }
    }

    // 7x7 Finder patterns + 1-module white separator
    function drawFinder(top, left) {
      for (let dr = -1; dr <= 7; dr += 1) {
        for (let dc = -1; dc <= 7; dc += 1) {
          const r = top + dr;
          const c = left + dc;
          if (r < 0 || r >= size || c < 0 || c >= size) continue;
          const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
          const dark =
            inOuter &&
            (dr === 0 ||
              dr === 6 ||
              dc === 0 ||
              dc === 6 ||
              (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
          setFunc(r, c, dark);
        }
      }
    }

    drawFinder(0, 0);
    drawFinder(0, size - 7);
    drawFinder(size - 7, 0);

    // Timing patterns
    for (let i = 8; i < size - 8; i += 1) {
      const dark = i % 2 === 0;
      setFunc(6, i, dark);
      setFunc(i, 6, dark);
    }

    // Alignment patterns
    const align = spec.align;
    for (let i = 0; i < align.length; i += 1) {
      for (let j = 0; j < align.length; j += 1) {
        const rCenter = align[i];
        const cCenter = align[j];
        if (
          (rCenter === 6 && cCenter === 6) ||
          (rCenter === 6 && cCenter === size - 7) ||
          (rCenter === size - 7 && cCenter === 6)
        ) {
          continue;
        }
        for (let dr = -2; dr <= 2; dr += 1) {
          for (let dc = -2; dc <= 2; dc += 1) {
            const dist = Math.max(Math.abs(dr), Math.abs(dc));
            setFunc(rCenter + dr, cCenter + dc, dist !== 1);
          }
        }
      }
    }

    // Reserve format info strips + fixed dark module
    for (let i = 0; i <= 8; i += 1) {
      if (i !== 6) {
        setFunc(8, i, false);
        setFunc(i, 8, false);
      }
    }
    for (let i = size - 8; i < size; i += 1) {
      setFunc(8, i, false);
      setFunc(i, 8, false);
    }
    // Fixed dark module at (4 * version + 9, 8)
    setFunc(size - 8, 8, true);

    // Version info blocks (versions 7..10)
    if (spec.version >= 7) {
      const vBits = computeVersionBits(spec.version);
      for (let i = 0; i < 18; i += 1) {
        const bit = ((vBits >>> i) & 1) === 1;
        const a = size - 11 + (i % 3);
        const b = Math.floor(i / 3);
        setFunc(a, b, bit);
        setFunc(b, a, bit);
      }
    }

    return { modules, isFunc };
  }

  function placeDataBits(modules, isFunc, finalBytes) {
    const size = modules.length;
    const totalBits = finalBytes.length * 8;
    let bitIndex = 0;
    let upward = true;

    for (let rightCol = size - 1; rightCol >= 1; rightCol -= 2) {
      if (rightCol === 6) {
        rightCol = 5;
      }
      for (let step = 0; step < size; step += 1) {
        const row = upward ? size - 1 - step : step;
        for (let offset = 0; offset < 2; offset += 1) {
          const col = rightCol - offset;
          if (isFunc[row][col]) continue;
          let dark = 0;
          if (bitIndex < totalBits) {
            const byteVal = finalBytes[bitIndex >>> 3];
            dark = (byteVal >>> (7 - (bitIndex & 7))) & 1;
            bitIndex += 1;
          }
          modules[row][col] = dark;
        }
      }
      upward = !upward;
    }
  }

  function maskBit(pattern, r, c) {
    switch (pattern) {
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

  function applyFormatInfo(matrix, maskPattern) {
    const size = matrix.length;
    const bits = computeFormatBits(maskPattern);

    // Top-left copy: bits 14..8 along row 8, bit 7 at (8,8), bits 6..0 up col 8
    const tlCoords = [
      [8, 0],
      [8, 1],
      [8, 2],
      [8, 3],
      [8, 4],
      [8, 5],
      [8, 7],
      [8, 8],
      [7, 8],
      [5, 8],
      [4, 8],
      [3, 8],
      [2, 8],
      [1, 8],
      [0, 8],
    ];
    // Split copy: bits 14..8 up col 8 from bottom, bits 7..0 right along row 8
    const splitCoords = [
      [size - 1, 8],
      [size - 2, 8],
      [size - 3, 8],
      [size - 4, 8],
      [size - 5, 8],
      [size - 6, 8],
      [size - 7, 8],
      [8, size - 8],
      [8, size - 7],
      [8, size - 6],
      [8, size - 5],
      [8, size - 4],
      [8, size - 3],
      [8, size - 2],
      [8, size - 1],
    ];

    for (let idx = 0; idx < 15; idx += 1) {
      const bit = (bits >>> (14 - idx)) & 1;
      matrix[tlCoords[idx][0]][tlCoords[idx][1]] = bit;
      matrix[splitCoords[idx][0]][splitCoords[idx][1]] = bit;
    }
    matrix[size - 8][8] = 1;
  }

  function evaluatePenalty(matrix) {
    const size = matrix.length;
    let penalty = 0;

    // Rule 1: Adjacent modules in row/col in same color (>= 5)
    for (let r = 0; r < size; r += 1) {
      let runColor = matrix[r][0];
      let runLen = 1;
      for (let c = 1; c < size; c += 1) {
        if (matrix[r][c] === runColor) {
          runLen += 1;
        } else {
          if (runLen >= 5) penalty += 3 + (runLen - 5);
          runColor = matrix[r][c];
          runLen = 1;
        }
      }
      if (runLen >= 5) penalty += 3 + (runLen - 5);
    }
    for (let c = 0; c < size; c += 1) {
      let runColor = matrix[0][c];
      let runLen = 1;
      for (let r = 1; r < size; r += 1) {
        if (matrix[r][c] === runColor) {
          runLen += 1;
        } else {
          if (runLen >= 5) penalty += 3 + (runLen - 5);
          runColor = matrix[r][c];
          runLen = 1;
        }
      }
      if (runLen >= 5) penalty += 3 + (runLen - 5);
    }

    // Rule 2: 2x2 blocks of same color
    for (let r = 0; r < size - 1; r += 1) {
      for (let c = 0; c < size - 1; c += 1) {
        const v = matrix[r][c];
        if (v === matrix[r][c + 1] && v === matrix[r + 1][c] && v === matrix[r + 1][c + 1]) {
          penalty += 3;
        }
      }
    }

    // Rule 3: Finder-like 1:1:3:1:1 patterns (10111010000 or 00001011101)
    function hasFinderLike(getVal, idx) {
      const a =
        getVal(idx) === 1 &&
        getVal(idx + 1) === 0 &&
        getVal(idx + 2) === 1 &&
        getVal(idx + 3) === 1 &&
        getVal(idx + 4) === 1 &&
        getVal(idx + 5) === 0 &&
        getVal(idx + 6) === 1 &&
        getVal(idx + 7) === 0 &&
        getVal(idx + 8) === 0 &&
        getVal(idx + 9) === 0 &&
        getVal(idx + 10) === 0;
      const b =
        getVal(idx) === 0 &&
        getVal(idx + 1) === 0 &&
        getVal(idx + 2) === 0 &&
        getVal(idx + 3) === 0 &&
        getVal(idx + 4) === 1 &&
        getVal(idx + 5) === 0 &&
        getVal(idx + 6) === 1 &&
        getVal(idx + 7) === 1 &&
        getVal(idx + 8) === 1 &&
        getVal(idx + 9) === 0 &&
        getVal(idx + 10) === 1;
      return a || b;
    }

    for (let r = 0; r < size; r += 1) {
      const row = matrix[r];
      for (let c = 0; c <= size - 11; c += 1) {
        if (hasFinderLike((i) => row[i], c)) penalty += 40;
      }
    }
    for (let c = 0; c < size; c += 1) {
      for (let r = 0; r <= size - 11; r += 1) {
        if (hasFinderLike((i) => matrix[i][c], r)) penalty += 40;
      }
    }

    // Rule 4: Dark/light ratio balance
    let darkCount = 0;
    for (let r = 0; r < size; r += 1) {
      for (let c = 0; c < size; c += 1) {
        darkCount += matrix[r][c];
      }
    }
    const total = size * size;
    const k = Math.floor(Math.abs(darkCount * 20 - total * 10) / total);
    penalty += k * 10;

    return penalty;
  }

  function encode(text) {
    const bytes = toUtf8Bytes(text);
    const spec = selectVersion(bytes.length);
    const dataCodewords = buildDataCodewords(bytes, spec);
    const finalBytes = interleaveBlocks(dataCodewords, spec);
    const { modules: baseModules, isFunc } = createFunctionMatrix(spec);
    placeDataBits(baseModules, isFunc, finalBytes);

    let bestPenalty = Infinity;
    let bestMask = 0;
    let bestMatrix = null;

    for (let pattern = 0; pattern < 8; pattern += 1) {
      const candidate = baseModules.map((row, r) => {
        const copy = new Uint8Array(row.length);
        for (let c = 0; c < row.length; c += 1) {
          copy[c] = isFunc[r][c] ? row[c] : row[c] ^ (maskBit(pattern, r, c) ? 1 : 0);
        }
        return copy;
      });
      applyFormatInfo(candidate, pattern);
      const score = evaluatePenalty(candidate);
      if (score < bestPenalty) {
        bestPenalty = score;
        bestMask = pattern;
        bestMatrix = candidate;
      }
    }

    return {
      version: spec.version,
      size: spec.size,
      mask: bestMask,
      ecLevel: "M",
      modules: bestMatrix,
    };
  }

  function renderToCanvas(canvas, text, options) {
    const opts = options || {};
    const quietZone = typeof opts.quietZone === "number" ? opts.quietZone : 4;
    const targetPx = typeof opts.pixelSize === "number" ? opts.pixelSize : 240;
    const darkColor = opts.darkColor || "#1E1512";
    const lightColor = opts.lightColor || "#FFFFFF";

    const qr = encode(text);
    const totalModules = qr.size + quietZone * 2;
    const modulePx = Math.max(2, Math.floor(targetPx / totalModules));
    const canvasPx = totalModules * modulePx;

    canvas.width = canvasPx;
    canvas.height = canvasPx;

    const ctx = canvas.getContext("2d");
    if (!ctx) return qr;

    ctx.imageSmoothingEnabled = false;
    ctx.fillStyle = lightColor;
    ctx.fillRect(0, 0, canvasPx, canvasPx);

    ctx.fillStyle = darkColor;
    for (let r = 0; r < qr.size; r += 1) {
      for (let c = 0; c < qr.size; c += 1) {
        if (qr.modules[r][c] === 1) {
          ctx.fillRect((c + quietZone) * modulePx, (r + quietZone) * modulePx, modulePx, modulePx);
        }
      }
    }
    return qr;
  }

  root.KijijiQr = Object.freeze({
    encode,
    renderToCanvas,
    VERSION_SPECS,
  });
})(typeof globalThis !== "undefined" ? globalThis : window);
