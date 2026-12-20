export const SECTOR = 4096;
export const MIB = 1048576;
export const APP_MAX_SIZE = 1536 * 1024;
export const NVS_SIZE = 48 * 1024;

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
    flashMiB: [4],
    method: 'uf2',
  },
};

export function s3FlashLayout(flashMiB) {
  if (flashMiB === 4) {
    return {
      flashMiB: 4,
      flashBytes: 4 * MIB,
      layoutId: 6,
      bootloader: 0x000000,
      table: 0x00f000,
      otadata: null,
      app: 0x010000,
      nvs: 0x190000,
      vault: 0x19c000,
      tableDigest: '3530d946adfa0377577a66fc6dac7d2c',
    };
  }
  if (flashMiB === 8) {
    return {
      flashMiB: 8,
      flashBytes: 8 * MIB,
      layoutId: 5,
      bootloader: 0x000000,
      table: 0x010000,
      otadata: 0x01d000,
      app: 0x020000,
      nvs: 0x011000,
      vault: 0x1a0000,
      tableDigest: 'a0ed39f10d967fb0d34d508c94cee243',
    };
  }
  throw new Error('当前仅支持 4 MiB 或 8 MiB 的 ESP32-S3 布局');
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
    isBlueKeyApp: false,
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
  if (boardMagic === 'BKIM') {
    const boardVersion = image[292];
    const role = image[293];
    const layoutId = image[294];
    const reserved = image[295];
    const minFlash = view.getUint32(296, true);
    details.isBlueKeyApp = true;
    details.layoutId = layoutId;
    details.minFlashMiB = minFlash / MIB;
    details.compat = readFixedString(image, 300, 32);

    if (boardVersion !== 1 || role !== 1 || reserved !== 0) {
      reasons.push('BlueKey 镜像头标志无效。');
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

export function inspectUf2(bytes) {
  const BLOCK_SIZE = 512;
  const MAGIC_START_0 = 0x0a324655;
  const MAGIC_START_1 = 0x9e5d5157;
  const MAGIC_END = 0x0ab16f30;
  const RP2350_FAMILIES = new Set([0xe48bff59, 0xe48bff57, 0xe48bff5a]);

  if (!(bytes instanceof Uint8Array) || bytes.length < BLOCK_SIZE || bytes.length % BLOCK_SIZE !== 0) {
    return { ok: false, reason: 'UF2 文件长度必须为 512 字节的整数倍。', blocks: 0, familyId: null };
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const totalBlocks = bytes.length / BLOCK_SIZE;
  let familyId = null;
  for (let i = 0; i < totalBlocks; i++) {
    const base = i * BLOCK_SIZE;
    if (
      view.getUint32(base, true) !== MAGIC_START_0 ||
      view.getUint32(base + 4, true) !== MAGIC_START_1 ||
      view.getUint32(base + 508, true) !== MAGIC_END
    ) {
      return { ok: false, reason: `UF2 第 ${i + 1} 块魔数校验失败，文件可能已损坏。`, blocks: totalBlocks, familyId };
    }
    const flags = view.getUint32(base + 8, true);
    if (flags & 0x2000) {
      const fam = view.getUint32(base + 28, true);
      if (familyId === null) familyId = fam;
      if (!RP2350_FAMILIES.has(fam)) {
        return {
          ok: false,
          reason: `UF2 芯片家族 ID（0x${fam.toString(16)}）不是 RP2350。`,
          blocks: totalBlocks,
          familyId: fam,
        };
      }
    }
  }
  return { ok: true, reason: '', blocks: totalBlocks, familyId };
}

export function classifyLocalS3Files(files, flashMiB, mode) {
  const layout = s3FlashLayout(flashMiB);
  const segments = [];
  const unmatched = [];
  let appInspect = null;

  for (const file of files) {
    const lower = file.name.toLowerCase();
    if (lower.includes('bootloader')) {
      if (mode === 'full') segments.push({ role: 'bootloader', name: file.name, address: layout.bootloader, data: file.data });
    } else if (lower.includes('partition')) {
      if (mode === 'full') segments.push({ role: 'partition_table', name: file.name, address: layout.table, data: file.data });
    } else if (lower.includes('ota_data')) {
      if (mode === 'full' && layout.otadata !== null) {
        segments.push({ role: 'otadata', name: file.name, address: layout.otadata, data: file.data });
      }
    } else if (lower.endsWith('.bin')) {
      const check = inspectEspAppImage(file.data, 9);
      if (check.ok || check.details.isBlueKeyApp || file.data[0] === 0xe9) {
        appInspect = check;
        segments.push({ role: 'app', name: file.name, address: layout.app, data: file.data });
      } else {
        unmatched.push(file.name);
      }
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
    if (layout.otadata !== null && !hasRole('otadata')) missing.push('ota_data_initial.bin');
  }

  segments.sort((a, b) => a.address - b.address);
  return { segments, missing, unmatched, appInspect };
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

export function supportedROM(info, secureMode, stub) {
  return !stub && info != null &&
    (info.flags === 0 || info.flags === 4) &&
    (!secureMode || info.flags === 4) &&
    info.flashCryptCnt === 0 &&
    Array.isArray(info.keyPurposes) && info.keyPurposes.length >= 6 &&
    info.keyPurposes.slice(0, 6).every(p => p === 0);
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
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
}

export function rejectedFlashData(error) {
  return /write to target Flash after seq \d+ failed with status 1,[457](?:,|$)/i.test(error?.message ?? '');
}

export function isRetryableSerialError(error) {
  return rejectedFlashData(error) ||
    /invalid head of packet|invalid escape|serial data stream stopped|no serial data|timed out|timedout|checksum/i.test(error?.message ?? '');
}
