export const SECTOR = 4096;
export const MIB = 1048576;
export const APP_MAX_SIZE = 1536 * 1024;
export const NVS_SIZE = 48 * 1024;
export const BASE_BAUD = 115200;
export const DEFAULT_AUTO_BAUD = 1500000;
export const UART_RATES = [2000000, 1500000, 1000000, 921600, 460800, 230400];
export const COMMUNITY_S3_PUBKEY_DIGEST =
  '28be0b3a7e764f81b7272e2030777cdc6009ad3f434d3a63ee21e45d4d9578ca';
export const COMMUNITY_RP2350_BOOTKEY_HASH =
  '32c3a3b00ffdb3acc208aedb73b46de510d1afea0a05d0422d55823913b220da';

const RP2350_FLASH_START = 0x10000000;
const RP2350_APP_MAX_BYTES = 0xff000;
const RP2350_E10_ADDR = 0x100fff00;
const RP2350_E10_EXT = 0x9957e304;
const RP2350_PAGE = 256;
const RP2350_ARM_FAMILY = 0xe48bff59;
const RP2350_ABSOLUTE_FAMILY = 0xe48bff57;
const RP2350_PICOBIN_START = 0xffffded3;
const RP2350_PICOBIN_END = 0xab123579;

export const SECURITY_FLAGS = {
  SECURE_BOOT_EN: 1 << 0,
  SECURE_BOOT_AGGRESSIVE_REVOKE: 1 << 1,
  SECURE_DOWNLOAD_ENABLE: 1 << 2,
  SECURE_BOOT_KEY_REVOKE0: 1 << 3,
  SECURE_BOOT_KEY_REVOKE1: 1 << 4,
  SECURE_BOOT_KEY_REVOKE2: 1 << 5,
  SOFT_DIS_JTAG: 1 << 6,
  HARD_DIS_JTAG: 1 << 7,
  DIS_USB: 1 << 8,
  DIS_DOWNLOAD_DCACHE: 1 << 9,
  DIS_DOWNLOAD_ICACHE: 1 << 10,
};

export const KEY_PURPOSE = {
  USER: 0,
  RESERVED: 1,
  XTS_AES_256_KEY_1: 2,
  XTS_AES_256_KEY_2: 3,
  XTS_AES_128_KEY: 4,
  HMAC_DOWN_ALL: 5,
  HMAC_DOWN_JTAG: 6,
  HMAC_DOWN_DIGITAL_SIGNATURE: 7,
  HMAC_UP: 8,
  SECURE_BOOT_DIGEST0: 9,
  SECURE_BOOT_DIGEST1: 10,
  SECURE_BOOT_DIGEST2: 11,
};

const ALLOWED_SECURITY_FLAGS =
  SECURITY_FLAGS.SECURE_BOOT_EN |
  SECURITY_FLAGS.SECURE_DOWNLOAD_ENABLE |
  SECURITY_FLAGS.SOFT_DIS_JTAG |
  SECURITY_FLAGS.HARD_DIS_JTAG;

const SB_DIGEST_PURPOSES = new Set([
  KEY_PURPOSE.SECURE_BOOT_DIGEST0,
  KEY_PURPOSE.SECURE_BOOT_DIGEST1,
  KEY_PURPOSE.SECURE_BOOT_DIGEST2,
]);

const ALLOWED_KEY_PURPOSES = new Set([
  KEY_PURPOSE.USER,
  KEY_PURPOSE.HMAC_UP,
  ...SB_DIGEST_PURPOSES,
]);

export const SUPPORTED_BOARDS = {
  'esp32-s3': {
    id: 'esp32-s3',
    label: 'ESP32-S3 SuperMini',
    flashMiB: [4, 8],
    method: 'esptool-serial',
    chipId: 9,
  },
  'rp2350-zero': {
    id: 'rp2350-zero',
    label: 'RP2350-Zero',
    flashMiB: [2, 4],
    method: 'uf2',
  },
};

export function s3FlashLayout(flashMiB) {
  if (![4, 8].includes(flashMiB)) throw new Error('当前仅支持 4 MiB 或 8 MiB 的 ESP32-S3 布局');
  return {
    flashMiB,
    flashBytes: flashMiB * MIB,
    layoutId: 6,
    bootloader: 0,
    table: 0xf000,
    app: 0x10000,
    nvs: 0x190000,
    vault: 0x19c000,
    tableDigest: flashMiB === 4 ? '3530d946adfa0377577a66fc6dac7d2c' : '972824a5cb7958060bd1b845227aa357',
    tableSha256: flashMiB === 4
      ? '7f78f128865cd9c315cfaeb9b967c27f59846d13a7b0563a697331ff4a98c823'
      : '7038b2e2974661aee10a0ec55c9c856eda7d00d820e1a5d7933ca7a1a2cf95aa',
  };
}

export function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return '—';
  if (bytes >= MIB) {
    const m = bytes / MIB;
    return `${Number.isInteger(m) ? m : m.toFixed(2)} MiB`;
  }
  if (bytes >= 1024) return `${Math.round(bytes / 1024)} KiB`;
  return `${bytes} B`;
}

export function hexAddr(addr) {
  return '0x' + Number(addr).toString(16).padStart(6, '0');
}

export function parseFlashSizeString(str) {
  if (typeof str !== 'string') return null;
  const match = /^(\d+(?:\.\d+)?)\s*(KB|MB)$/i.exec(str.trim());
  if (!match) return null;
  const value = Number(match[1]);
  const unit = match[2].toUpperCase();
  if (!Number.isFinite(value) || value <= 0) return null;
  return unit === 'MB' ? value : value / 1024;
}

const asciiDecoder = new TextDecoder('utf-8', { fatal: false });
function readFixedString(bytes, offset, length) {
  const slice = bytes.subarray(offset, offset + length);
  const end = slice.indexOf(0);
  return asciiDecoder.decode(end < 0 ? slice : slice.subarray(0, end)).trim();
}

export function inspectEspAppImage(image, romChipId = null) {
  const reasons = [];
  const details = {
    size: image instanceof Uint8Array ? image.length : 0,
    chipId: 0,
    version: '',
    project: '',
    build: '',
    idf: '',
    minFlashMiB: 0,
    layoutId: 0,
    compat: '',
    hasSignatureSector: false,
    isSteadKeyApp: false,
  };

  if (!(image instanceof Uint8Array) || image.length < 332) {
    reasons.push('文件过小，不是有效的 ESP-IDF 应用镜像。');
    return { ok: false, reasons, details };
  }

  const view = new DataView(image.buffer, image.byteOffset, image.byteLength);
  const magic = image[0];
  const segments = image[1];
  const chipId = view.getUint16(12, true);
  const hashAppended = image[23];
  const segmentLength = view.getUint32(28, true);
  const appMagic = view.getUint32(32, true);

  details.chipId = chipId;
  details.version = readFixedString(image, 48, 32);
  details.project = readFixedString(image, 80, 32);
  details.build = [readFixedString(image, 128, 16), readFixedString(image, 112, 16)].filter(Boolean).join(' ');
  details.idf = readFixedString(image, 144, 32);

  if (magic !== 0xe9 || !segments || hashAppended !== 1 || segmentLength < 300 || appMagic !== 0xabcd5432) {
    reasons.push('不是有效的 ESP-IDF 应用程序镜像。');
  }
  if (romChipId !== null && romChipId !== undefined && chipId !== romChipId) {
    reasons.push(`镜像目标芯片 ID 为 ${chipId}，与当前连接的芯片 ID ${romChipId} 不匹配。`);
  }
  if (image.length > APP_MAX_SIZE) {
    reasons.push(`镜像体积超过主应用分区上限（${formatBytes(APP_MAX_SIZE)}）。`);
  }

  const boardMagic = readFixedString(image, 288, 4);
  if (boardMagic === 'SKIM') {
    const boardVersion = image[292];
    const role = image[293];
    const layoutId = image[294];
    const reserved = image[295];
    const minFlash = view.getUint32(296, true);
    details.isSteadKeyApp = true;
    details.layoutId = layoutId;
    details.minFlashMiB = minFlash / MIB;
    details.compat = readFixedString(image, 300, 32);

    if (boardVersion !== 1 || role !== 1 || reserved !== 0) {
      reasons.push('SteadKey 镜像头标志无效。');
    }
    if (minFlash !== 4 * MIB && minFlash !== 8 * MIB) {
      reasons.push(`镜像声明的 Flash 容量（${formatBytes(minFlash)}）不受支持，当前仅支持 4 / 8 MiB。`);
    } else if (layoutId !== s3FlashLayout(minFlash / MIB).layoutId) {
      reasons.push('镜像声明的分区布局与容量不匹配。');
    }
  }

  if (image.length >= 2 * SECTOR && image.length % SECTOR === 0) {
    const sigOffset = image.length - SECTOR;
    if (image[sigOffset] === 0xe7 && image[sigOffset + 1] === 2) {
      details.hasSignatureSector = true;
    }
  }

  return { ok: reasons.length === 0, reasons: [...new Set(reasons)], details };
}

export function inspectUf2(bytes, flashMiB) {
  const BLOCK_SIZE = 512;
  const MAGIC_START_0 = 0x0a324655;
  const MAGIC_START_1 = 0x9e5d5157;
  const MAGIC_END = 0x0ab16f30;
  const empty = { ok: false, reason: '', blocks: 0, familyId: null, detectedFlashMiB: null, payload: null, sizeBytes: 0 };

  if (!(bytes instanceof Uint8Array) || bytes.length < BLOCK_SIZE || bytes.length % BLOCK_SIZE !== 0) {
    return { ...empty, reason: 'UF2 文件长度必须为 512 字节的整数倍。' };
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const totalBlocks = bytes.length / BLOCK_SIZE;
  const pages = new Map();
  let familyId = null;
  let hasE10 = false;
  let expectedPages = null;

  for (let i = 0; i < totalBlocks; i++) {
    const base = i * BLOCK_SIZE;
    if (
      view.getUint32(base, true) !== MAGIC_START_0 ||
      view.getUint32(base + 4, true) !== MAGIC_START_1 ||
      view.getUint32(base + 508, true) !== MAGIC_END
    ) {
      return { ...empty, reason: `UF2 第 ${i + 1} 块魔数校验失败，文件可能已损坏。`, blocks: totalBlocks, familyId };
    }
    const flags = view.getUint32(base + 8, true);
    const addr = view.getUint32(base + 12, true);
    const size = view.getUint32(base + 16, true);
    const blockIdx = view.getUint32(base + 20, true);
    const blockTot = view.getUint32(base + 24, true);
    const fam = view.getUint32(base + 28, true);

    if (size !== RP2350_PAGE) {
      return { ...empty, reason: `UF2 第 ${i + 1} 块数据长度异常（${size}）。`, blocks: totalBlocks, familyId };
    }

    if ((flags & 0x2000) && fam === RP2350_ABSOLUTE_FAMILY) {
      const ext = view.getUint32(base + 32 + RP2350_PAGE, true);
      let allEf = true;
      for (let j = 0; j < RP2350_PAGE; j++) {
        if (bytes[base + 32 + j] !== 0xef) {
          allEf = false;
          break;
        }
      }
      if (i !== 0 || flags !== 0xa000 || addr !== RP2350_E10_ADDR || blockIdx !== 0 || blockTot !== 2 || !allEf || ext !== RP2350_E10_EXT) {
        return { ...empty, reason: 'UF2 RP2350-E10 引导兼容块异常。', blocks: totalBlocks, familyId: fam };
      }
      hasE10 = true;
      continue;
    }

    if (!(flags & 0x2000) || fam !== RP2350_ARM_FAMILY) {
      return {
        ...empty,
        reason: `UF2 芯片家族 ID（0x${fam.toString(16)}）不是有效的 RP2350 ARM 镜像。`,
        blocks: totalBlocks,
        familyId: fam,
      };
    }
    if (familyId === null) familyId = fam;
    const rel = addr - RP2350_FLASH_START;
    if (flags !== 0x2000 || rel < 0 || rel >= RP2350_APP_MAX_BYTES || rel % RP2350_PAGE !== 0) {
      return { ...empty, reason: `UF2 第 ${i + 1} 块写入地址越界或未对齐。`, blocks: totalBlocks, familyId };
    }
    if (expectedPages === null) expectedPages = blockTot;
    if (blockTot !== expectedPages || blockIdx !== rel / RP2350_PAGE || pages.has(blockIdx)) {
      return { ...empty, reason: `UF2 第 ${i + 1} 块序号或总数不连续。`, blocks: totalBlocks, familyId };
    }
    pages.set(blockIdx, bytes.subarray(base + 32, base + 32 + RP2350_PAGE));
  }

  if (!hasE10 || expectedPages === null || pages.size !== expectedPages) {
    return { ...empty, reason: 'UF2 文件不完整或缺少 RP2350-E10 兼容块。', blocks: totalBlocks, familyId };
  }

  const sizeBytes = expectedPages * RP2350_PAGE;
  if (sizeBytes === 0 || sizeBytes > RP2350_APP_MAX_BYTES) {
    return { ...empty, reason: 'UF2 应用体积超出 1 MiB 安全上限。', blocks: totalBlocks, familyId };
  }
  const payload = new Uint8Array(sizeBytes);
  for (let idx = 0; idx < expectedPages; idx++) {
    const chunk = pages.get(idx);
    if (!chunk) return { ...empty, reason: 'UF2 文件缺少数据页。', blocks: totalBlocks, familyId };
    payload.set(chunk, idx * RP2350_PAGE);
  }

  const text = new TextDecoder('latin1').decode(payload);
  let detectedFlashMiB = null;
  if (text.includes('steadkey-rp2350-zero-2m')) detectedFlashMiB = 2;
  else if (text.includes('steadkey-rp2350-zero-4m')) detectedFlashMiB = 4;

  if (flashMiB !== undefined) {
    if (detectedFlashMiB === null) {
      return {
        ok: false,
        reason: `未能识别为 SteadKey RP2350 ${flashMiB} MiB 固件。`,
        blocks: totalBlocks,
        familyId,
        detectedFlashMiB,
        payload,
        sizeBytes,
      };
    }
    if (detectedFlashMiB !== Number(flashMiB)) {
      return {
        ok: false,
        reason: `该固件适用于 RP2350-Zero ${detectedFlashMiB} MiB，与当前所选 ${flashMiB} MiB 不一致，请先切换 Flash 容量。`,
        blocks: totalBlocks,
        familyId,
        detectedFlashMiB,
        payload,
        sizeBytes,
      };
    }
  }

  return { ok: true, reason: '', blocks: totalBlocks, familyId, detectedFlashMiB, payload, sizeBytes };
}

// --- Pure-JS secp256k1 ECDSA verification (Web Crypto lacks secp256k1) ---
const SECP_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP_GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const SECP_GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;

function mod(a, m = SECP_P) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modInv(a, m) {
  let lm = 1n, hm = 0n;
  let low = mod(a, m), high = m;
  while (low > 1n) {
    const q = high / low;
    [lm, hm] = [hm - lm * q, lm];
    [low, high] = [high - low * q, low];
  }
  return mod(lm, m);
}

function bytesToBigIntBE(bytes) {
  let v = 0n;
  for (let i = 0; i < bytes.length; i++) v = (v << 8n) | BigInt(bytes[i]);
  return v;
}

function secpAdd(P, Q) {
  if (!P) return Q;
  if (!Q) return P;
  const [x1, y1] = P;
  const [x2, y2] = Q;
  if (x1 === x2) {
    if (y1 !== y2 || y1 === 0n) return null;
    const lam = mod(3n * x1 * x1 * modInv(2n * y1, SECP_P));
    const x3 = mod(lam * lam - 2n * x1);
    const y3 = mod(lam * (x1 - x3) - y1);
    return [x3, y3];
  }
  const lam = mod((y2 - y1) * modInv(mod(x2 - x1), SECP_P));
  const x3 = mod(lam * lam - x1 - x2);
  const y3 = mod(lam * (x1 - x3) - y1);
  return [x3, y3];
}

function secpMul(k, P) {
  let res = null;
  let addend = P;
  let n = k;
  while (n > 0n) {
    if (n & 1n) res = secpAdd(res, addend);
    addend = secpAdd(addend, addend);
    n >>= 1n;
  }
  return res;
}

export function verifySecp256k1Ecdsa(hash32, sig64, pubkey64) {
  if (
    !(hash32 instanceof Uint8Array) || hash32.length !== 32 ||
    !(sig64 instanceof Uint8Array) || sig64.length !== 64 ||
    !(pubkey64 instanceof Uint8Array) || pubkey64.length !== 64
  ) {
    return false;
  }
  const r = bytesToBigIntBE(sig64.subarray(0, 32));
  const s = bytesToBigIntBE(sig64.subarray(32, 64));
  if (r < 1n || r >= SECP_N || s < 1n || s >= SECP_N) return false;
  const qx = bytesToBigIntBE(pubkey64.subarray(0, 32));
  const qy = bytesToBigIntBE(pubkey64.subarray(32, 64));
  if (qx >= SECP_P || qy >= SECP_P) return false;
  if (mod(qy * qy) !== mod(qx * qx * qx + 7n)) return false;

  const z = mod(bytesToBigIntBE(hash32), SECP_N);
  const w = modInv(s, SECP_N);
  const u1 = mod(z * w, SECP_N);
  const u2 = mod(r * w, SECP_N);
  const R = secpAdd(secpMul(u1, [SECP_GX, SECP_GY]), secpMul(u2, [qx, qy]));
  if (!R) return false;
  return mod(R[0], SECP_N) === r;
}

function parsePicobinBlocks(payload) {
  const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  const blocks = [];
  for (let i = 0; i <= payload.length - 12; i += 4) {
    if (view.getUint32(i, true) !== RP2350_PICOBIN_START) continue;
    let p = i + 4;
    const items = [];
    while (p + 4 <= payload.length) {
      const w = view.getUint32(p, true);
      const rawType = w & 0x7f;
      if (rawType === 0x7f) {
        if (p + 12 <= payload.length && view.getUint32(p + 8, true) === RP2350_PICOBIN_END) {
          blocks.push({ start: i, end: p + 12, items });
        }
        break;
      }
      const sizeFlag = (w >>> 7) & 1;
      const sizeWords = sizeFlag ? (w >>> 8) & 0xffff : (w >>> 8) & 0xff;
      if (sizeWords === 0 || p + sizeWords * 4 > payload.length) break;
      items.push({ offset: p, word: w, type: rawType & 0x3f, sizeBytes: sizeWords * 4 });
      p += sizeWords * 4;
    }
  }
  return blocks;
}

export async function verifyRp2350Uf2Signature(payload, { expectedBootkeyHash = null } = {}) {
  const empty = { ok: false, signed: false, reasons: [], bootkeyHash: '', imageSha256: '' };
  if (!(payload instanceof Uint8Array) || payload.length < 16) return empty;

  const blocks = parsePicobinBlocks(payload);
  const sigBlock = blocks.find(b => b.items.some(it => it.type === 0x09));
  if (!sigBlock) return empty;

  const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  const sigItem = sigBlock.items.find(it => it.type === 0x09);
  const hashDefItem = sigBlock.items.find(it => it.type === 0x07);
  const loadMapItem = sigBlock.items.find(it => it.type === 0x06);
  const hashValItem = sigBlock.items.find(it => it.type === 0x0b);

  const reasons = [];
  const sigSubtype = (sigItem.word >>> 24) & 0xff;
  if (sigSubtype !== 0x01 || sigItem.sizeBytes !== 132) {
    return { ...empty, signed: true, reasons: ['Unsupported RP2350 signature item format (expected secp256k1)'] };
  }

  const pubkey64 = payload.subarray(sigItem.offset + 4, sigItem.offset + 68);
  const sig64 = payload.subarray(sigItem.offset + 68, sigItem.offset + 132);
  const bootkeyHash = await sha256Hex(pubkey64);

  if (expectedBootkeyHash && bootkeyHash !== expectedBootkeyHash.toLowerCase()) {
    reasons.push(`BOOTKEY digest mismatch (got ${bootkeyHash.slice(0, 12)}…)`);
  }

  if (!hashDefItem || hashDefItem.sizeBytes < 8) {
    reasons.push('Missing RP2350 HASH_DEF item');
    return { ok: false, signed: true, reasons, bootkeyHash, imageSha256: '' };
  }

  const hashType = payload[hashDefItem.offset + 3];
  const blockWordsToHash = view.getUint16(hashDefItem.offset + 4, true);
  if (hashType !== 0x01) {
    reasons.push(`Unsupported RP2350 hash algorithm (${hashType})`);
    return { ok: false, signed: true, reasons, bootkeyHash, imageSha256: '' };
  }

  const blockHashEnd = sigBlock.start + blockWordsToHash * 4;
  if (blockHashEnd > sigItem.offset || blockHashEnd > payload.length) {
    reasons.push('RP2350 HASH_DEF range exceeds signature item');
    return { ok: false, signed: true, reasons, bootkeyHash, imageSha256: '' };
  }

  // Gather hashed ranges from LOAD_MAP + signature block header up to blockWordsToHash
  const chunks = [];
  if (loadMapItem) {
    const entryCount = (loadMapItem.word >>> 24) & 0x7f;
    if (loadMapItem.sizeBytes < 4 + entryCount * 12) {
      reasons.push('Malformed RP2350 LOAD_MAP item');
      return { ok: false, signed: true, reasons, bootkeyHash, imageSha256: '' };
    }
    for (let i = 0; i < entryCount; i++) {
      const eOff = loadMapItem.offset + 4 + i * 12;
      const relSrc = view.getInt32(eOff, true);
      const len = view.getUint32(eOff + 8, true);
      const start = loadMapItem.offset + relSrc;
      const end = start + len;
      if (start < 0 || end > payload.length || end < start) {
        reasons.push('RP2350 LOAD_MAP range out of bounds');
        return { ok: false, signed: true, reasons, bootkeyHash, imageSha256: '' };
      }
      chunks.push(payload.subarray(start, end));
    }
  } else {
    chunks.push(payload.subarray(0, sigBlock.start));
  }
  chunks.push(payload.subarray(sigBlock.start, blockHashEnd));

  const totalLen = chunks.reduce((sum, c) => sum + c.length, 0);
  const hashed = new Uint8Array(totalLen);
  let cursor = 0;
  for (const c of chunks) {
    hashed.set(c, cursor);
    cursor += c.length;
  }

  const hashBytes = new Uint8Array(await crypto.subtle.digest('SHA-256', hashed));
  const imageSha256 = bytesToHex(hashBytes);

  if (hashValItem && hashValItem.sizeBytes >= 36) {
    const storedHash = bytesToHex(payload.subarray(hashValItem.offset + 4, hashValItem.offset + 36));
    if (storedHash !== imageSha256) {
      reasons.push('RP2350 HASH_VALUE does not match computed image SHA-256');
    }
  }

  if (reasons.length === 0 && !verifySecp256k1Ecdsa(hashBytes, sig64, pubkey64)) {
    reasons.push('RP2350 secp256k1 ECDSA signature verification failed');
  }

  return {
    ok: reasons.length === 0,
    signed: true,
    reasons,
    bootkeyHash,
    imageSha256,
  };
}

export function detectS3FileRole(data) {
  if (!(data instanceof Uint8Array)) return null;
  if (data.length >= 32 && data.length <= 4096 && data.length % 32 === 0 && data[0] === 0xaa && data[1] === 0x50) {
    return 'partition_table';
  }
  if (data.length >= 36 && data[0] === 0xe9) {
    const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
    const chipId = view.getUint16(12, true);
    const off32 = view.getUint32(32, true);
    if (off32 === 0xabcd5432) return 'app';
    if (chipId === 9 && data.length >= 8192 && data.length <= 0xf000) return 'bootloader';
  }
  return null;
}

export function classifyLocalS3Files(files, flashMiB, mode) {
  const layout = s3FlashLayout(flashMiB);
  const segments = [];
  const unmatched = [];
  const ignored = [];
  let appInspect = null;

  for (const file of files) {
    const role = detectS3FileRole(file.data);
    if (role === 'bootloader') {
      if (mode === 'full') segments.push({ role: 'bootloader', name: file.name, address: layout.bootloader, data: file.data });
      else ignored.push(file.name);
    } else if (role === 'partition_table') {
      if (mode === 'full') segments.push({ role: 'partition_table', name: file.name, address: layout.table, data: file.data });
      else ignored.push(file.name);
    } else if (role === 'app') {
      appInspect = inspectEspAppImage(file.data, 9);
      segments.push({ role: 'app', name: file.name, address: layout.app, data: file.data });
    } else {
      unmatched.push(file.name);
    }
  }

  const missing = [];
  const hasRole = role => segments.some(s => s.role === role);
  if (!hasRole('app')) missing.push('主应用固件（.bin）');
  if (mode === 'full') {
    if (!hasRole('bootloader')) missing.push('bootloader.bin');
    if (!hasRole('partition_table')) missing.push('partition-table.bin');
  }

  segments.sort((a, b) => a.address - b.address);
  return { segments, missing, unmatched, ignored, appInspect };
}

export function validateManifest(raw) {
  if (!raw || typeof raw !== 'object' || raw.schema_version !== 1) {
    return { valid: false, reason: 'manifest.json 格式版本不支持', identities: [], releases: [] };
  }
  const identities = Array.isArray(raw.identities)
    ? raw.identities.filter(x => x && typeof x.id === 'string' && typeof x.label === 'string')
    : [];
  const releases = Array.isArray(raw.releases)
    ? raw.releases.filter(r => r && typeof r.version === 'string' && Array.isArray(r.builds))
        .map(r => ({
          ...r,
          builds: r.builds.filter(b => b.board !== 'esp32-s3' ||
            (SUPPORTED_BOARDS[b.board].flashMiB.includes(b.flash_mib) &&
              b.files?.some(f => f.role === 'app' && f.address === s3FlashLayout(b.flash_mib).app))),
        }))
    : [];
  return {
    valid: true,
    note: typeof raw.note === 'string' ? raw.note : '',
    updatedAt: raw.updated_at ?? null,
    defaultChannel: raw.default_channel ?? 'stable',
    identities,
    releases,
  };
}

export function findManifestBuild(manifest, { board, flashMiB, identity, version, signed }) {
  const release = manifest.releases.find(r => r.version === version);
  if (!release) return null;
  const build = release.builds.find(
    b =>
      b.board === board &&
      Number(b.flash_mib) === Number(flashMiB) &&
      b.identity === identity &&
      (signed === undefined || Boolean(b.signed) === Boolean(signed)),
  );
  return build ? { release, build } : null;
}

export function classifyRomSecurity(info, secureMode, stub) {
  const empty = {
    supported: false,
    reason: '',
    secureDownload: false,
    secureBoot: false,
    jtagDisabled: false,
    hmacRoot: false,
    sbDigestSlots: [],
    hmacSlots: [],
    protectedDevice: false,
    canReadFlash: false,
  };
  if (stub) return { ...empty, reason: 'Stub flasher mode is not allowed' };
  if (!info || !Array.isArray(info.keyPurposes) || info.keyPurposes.length < 6) {
    return { ...empty, reason: 'Missing ROM security info' };
  }
  const flags = Number(info.flags) >>> 0;
  const secureDownload = (flags & SECURITY_FLAGS.SECURE_DOWNLOAD_ENABLE) !== 0;
  const secureBoot = (flags & SECURITY_FLAGS.SECURE_BOOT_EN) !== 0;
  const jtagDisabled = (flags & (SECURITY_FLAGS.HARD_DIS_JTAG | SECURITY_FLAGS.SOFT_DIS_JTAG)) !== 0;
  const purposes = info.keyPurposes.slice(0, 6);
  const hmacSlots = [];
  const sbDigestSlots = [];
  for (let i = 0; i < purposes.length; i++) {
    if (purposes[i] === KEY_PURPOSE.HMAC_UP) hmacSlots.push(i);
    if (SB_DIGEST_PURPOSES.has(purposes[i])) sbDigestSlots.push(i);
  }
  const hmacRoot = hmacSlots.length > 0;
  const flashCryptKnown = typeof info.flashCryptCnt === 'number';
  const flashEncrypted = flashCryptKnown && info.flashCryptCnt !== 0;
  const protectedDevice = secureDownload || secureBoot || jtagDisabled || hmacRoot || flashEncrypted;
  const base = {
    ...empty,
    secureDownload,
    secureBoot,
    jtagDisabled,
    hmacRoot,
    flashCryptKnown,
    flashEncrypted,
    sbDigestSlots,
    hmacSlots,
    protectedDevice,
    canReadFlash: !secureDownload,
  };

  if (info.flashCryptCnt !== 0) {
    return { ...base, reason: 'Flash Encryption is enabled or partially provisioned (unsupported)' };
  }
  if ((flags & ~ALLOWED_SECURITY_FLAGS) !== 0) {
    return { ...base, reason: `Unsupported ROM security flags (0x${flags.toString(16)})` };
  }
  if (secureMode && !secureDownload) {
    return { ...base, reason: 'ROM secure download state mismatch' };
  }
  const badPurpose = purposes.find(p => !ALLOWED_KEY_PURPOSES.has(p));
  if (badPurpose !== undefined) {
    return { ...base, reason: `Unsupported eFuse key purpose (${badPurpose})` };
  }
  if (secureBoot && sbDigestSlots.length === 0) {
    return { ...base, reason: 'SECURE_BOOT_EN is set without any SECURE_BOOT_DIGEST key slot' };
  }
  return { ...base, supported: true };
}

export function supportedROM(info, secureMode, stub) {
  return classifyRomSecurity(info, secureMode, stub).supported;
}

export function baudCandidates(preferred = 'auto', { allowFast = true, below = Infinity } = {}) {
  if (!allowFast || below <= BASE_BAUD) return [BASE_BAUD];
  const startMax = preferred === 'auto' ? DEFAULT_AUTO_BAUD : Number(preferred);
  if (Number.isNaN(startMax) || startMax <= BASE_BAUD) return [BASE_BAUD];
  const fast = UART_RATES.filter(r => r <= startMax && r < below);
  return [...fast, BASE_BAUD];
}

export function bytesToHex(bytes) {
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

export function containsBytes(haystack, needle) {
  if (!(haystack instanceof Uint8Array) || !(needle instanceof Uint8Array) || needle.length === 0) {
    return false;
  }
  outer: for (let i = 0; i <= haystack.length - needle.length; i++) {
    if (haystack[i] !== needle[0]) continue;
    for (let j = 1; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return true;
  }
  return false;
}

let crcTable = null;
export function crc32(bytes) {
  if (!crcTable) {
    crcTable = new Uint32Array(256);
    for (let i = 0; i < 256; i++) {
      let c = i;
      for (let j = 0; j < 8; j++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      crcTable[i] = c >>> 0;
    }
  }
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc = crcTable[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function bytesToBase64Url(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function reverseBytes(bytes) {
  const out = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) out[i] = bytes[bytes.length - 1 - i];
  return out;
}

function uint32ToMinimalBE(value) {
  const out = [];
  let v = value >>> 0;
  do {
    out.unshift(v & 0xff);
    v >>>= 8;
  } while (v > 0);
  return new Uint8Array(out);
}

export function hasSbv2SignatureSector(data) {
  return (
    data instanceof Uint8Array &&
    data.length >= 2 * SECTOR &&
    data.length % SECTOR === 0 &&
    data[data.length - SECTOR] === 0xe7 &&
    data[data.length - SECTOR + 1] === 2
  );
}

export async function verifySbv2Image(data, { expectedPubKeyDigest = null } = {}) {
  if (!(data instanceof Uint8Array) || data.length < 2 * SECTOR || data.length % SECTOR !== 0) {
    return { ok: false, signed: false, reasons: [], pubKeyDigest: '', imageSha256: '' };
  }
  const sigOffset = data.length - SECTOR;
  const sigSector = data.subarray(sigOffset);
  if (sigSector[0] !== 0xe7 || sigSector[1] !== 2) {
    return { ok: false, signed: false, reasons: [], pubKeyDigest: '', imageSha256: '' };
  }

  const reasons = [];
  const image = data.subarray(0, sigOffset);
  const view = new DataView(sigSector.buffer, sigSector.byteOffset, sigSector.byteLength);

  if (sigSector[2] !== 0 || sigSector[3] !== 0) {
    reasons.push('Invalid SBV2 signature block padding');
  }

  const storedDigest = bytesToHex(sigSector.subarray(4, 36));
  const imageSha256 = await sha256Hex(image);
  if (storedDigest !== imageSha256) {
    reasons.push('Image SHA-256 does not match SBV2 signature block');
  }

  // SBV2 RSA-3072 public key struct: n (384B LE) + e (4B LE) + rinv (384B LE) + mprime (4B LE) = 776B
  const pubkeyRaw = sigSector.subarray(36, 36 + 776);
  const pubKeyDigestBytes = new Uint8Array(await crypto.subtle.digest('SHA-256', pubkeyRaw));
  const pubKeyDigest = bytesToHex(pubKeyDigestBytes);
  const modulusLE = sigSector.subarray(36, 36 + 384);
  const exponent = view.getUint32(36 + 384, true);
  const sigLE = sigSector.subarray(36 + 776, 36 + 776 + 384);
  const storedCrc = view.getUint32(1196, true);
  const computedCrc = crc32(sigSector.subarray(0, 1196));

  if (storedCrc !== computedCrc) {
    reasons.push('SBV2 signature block CRC-32 mismatch');
  }
  if (exponent < 3 || (exponent & 1) === 0) {
    reasons.push(`Unsupported SBV2 RSA exponent (${exponent})`);
  }
  if (expectedPubKeyDigest && pubKeyDigest !== expectedPubKeyDigest.toLowerCase()) {
    reasons.push(`Signing key digest mismatch (got ${pubKeyDigest.slice(0, 12)}…)`);
  }

  if (reasons.length === 0) {
    try {
      const key = await crypto.subtle.importKey(
        'jwk',
        {
          kty: 'RSA',
          n: bytesToBase64Url(reverseBytes(modulusLE)),
          e: bytesToBase64Url(uint32ToMinimalBE(exponent)),
          alg: 'PS256',
          ext: true,
        },
        { name: 'RSA-PSS', hash: 'SHA-256' },
        false,
        ['verify'],
      );
      const valid = await crypto.subtle.verify(
        { name: 'RSA-PSS', saltLength: 32 },
        key,
        reverseBytes(sigLE),
        image,
      );
      if (!valid) reasons.push('SBV2 RSA-3072 PSS signature verification failed');
    } catch (err) {
      reasons.push(`SBV2 signature verification error: ${err?.message ?? err}`);
    }
  }

  return {
    ok: reasons.length === 0,
    signed: true,
    reasons,
    pubKeyDigest,
    pubKeyDigestBytes,
    imageSha256,
  };
}

export function normalizeMd5Digest(digest) {
  if (typeof digest !== 'string') return '';
  if (/^(?:3[0-9]|6[1-6]|4[1-6]){32}$/i.test(digest)) {
    return digest.match(/../g).map(b => String.fromCharCode(parseInt(b, 16))).join('').toLowerCase();
  }
  return digest.toLowerCase();
}

export async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return bytesToHex(new Uint8Array(digest));
}

export function rejectedFlashData(error) {
  return /write to target Flash after seq \d+ failed with status 1,[457](?:,|$)/i.test(error?.message ?? '');
}

export function isRetryableSerialError(error) {
  return rejectedFlashData(error) ||
    /invalid head of packet|invalid escape|serial data stream stopped|no serial data|timed out|timedout|checksum/i.test(error?.message ?? '');
}
