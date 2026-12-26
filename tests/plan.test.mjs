import test from 'node:test';
import assert from 'node:assert/strict';
import {
  COMMUNITY_RP2350_BOOTKEY_HASH,
  COMMUNITY_S3_PUBKEY_DIGEST,
  KEY_PURPOSE,
  SECURITY_FLAGS,
  SUPPORTED_BOARDS,
  baudCandidates,
  classifyLocalS3Files,
  classifyRomSecurity,
  containsBytes,
  crc32,
  findManifestBuild,
  hasSbv2SignatureSector,
  inspectEspAppImage,
  inspectUf2,
  normalizeMd5Digest,
  parseFlashSizeString,
  s3FlashLayout,
  supportedROM,
  validateManifest,
  verifyRp2350Uf2Signature,
  verifySbv2Image,
} from '../dist/flash/plan.mjs';

test('supports only 4/8 MiB S3 and 2/4 MiB RP2350', () => {
  assert.deepEqual(SUPPORTED_BOARDS['esp32-s3'].flashMiB, [4, 8]);
  assert.deepEqual(SUPPORTED_BOARDS['rp2350-zero'].flashMiB, [2, 4]);
  assert.throws(() => s3FlashLayout(2));
  assert.equal(s3FlashLayout(4).table, 0x00f000);
  assert.equal(s3FlashLayout(4).app, 0x010000);
  assert.equal(s3FlashLayout(8).table, 0xf000);
  assert.equal(s3FlashLayout(8).app, 0x10000);
  assert.equal(s3FlashLayout(8).vault, 0x19c000);
});

test('inspectEspAppImage accepts unsigned SteadKey S3 4 MiB image', () => {
  const img = new Uint8Array(8192);
  const view = new DataView(img.buffer);
  img[0] = 0xe9;
  img[1] = 3;
  view.setUint16(12, 9, true); // esp32s3
  img[23] = 1; // hash appended
  view.setUint32(28, 340, true);
  view.setUint32(32, 0xabcd5432, true);
  img.set(new TextEncoder().encode('1.0.0'), 48);
  img.set(new TextEncoder().encode('SKIM'), 288);
  img[292] = 1; // version
  img[293] = 1; // role
  img[294] = 6; // layoutId for 4 MiB
  img[295] = 0; // reserved
  view.setUint32(296, 4 * 1048576, true);

  const res = inspectEspAppImage(img, 9);
  assert.equal(res.ok, true);
  assert.equal(res.details.isSteadKeyApp, true);
  assert.equal(res.details.minFlashMiB, 4);
  assert.equal(res.details.hasSignatureSector, false);
});

test('inspectEspAppImage rejects 2 MiB SteadKey header', () => {
  const img = new Uint8Array(8192);
  const view = new DataView(img.buffer);
  img[0] = 0xe9;
  img[1] = 1;
  view.setUint16(12, 9, true);
  img[23] = 1;
  view.setUint32(28, 340, true);
  view.setUint32(32, 0xabcd5432, true);
  img.set(new TextEncoder().encode('SKIM'), 288);
  img[292] = 1;
  img[293] = 1;
  img[294] = 4;
  view.setUint32(296, 2 * 1048576, true);

  const res = inspectEspAppImage(img, 9);
  assert.equal(res.ok, false);
});

test('inspectUf2 validates RP2350-E10 block, family, contiguity and capacity', () => {
  const buf = new Uint8Array(1024);
  const view = new DataView(buf.buffer);
  // Block 0: RP2350-E10 errata workaround
  view.setUint32(0, 0x0a324655, true);
  view.setUint32(4, 0x9e5d5157, true);
  view.setUint32(8, 0xa000, true);
  view.setUint32(12, 0x100fff00, true);
  view.setUint32(16, 256, true);
  view.setUint32(20, 0, true);
  view.setUint32(24, 2, true);
  view.setUint32(28, 0xe48bff57, true);
  buf.fill(0xef, 32, 32 + 256);
  view.setUint32(32 + 256, 0x9957e304, true);
  view.setUint32(508, 0x0ab16f30, true);
  // Block 1: Main ARM flash page
  const b1 = 512;
  view.setUint32(b1 + 0, 0x0a324655, true);
  view.setUint32(b1 + 4, 0x9e5d5157, true);
  view.setUint32(b1 + 8, 0x2000, true);
  view.setUint32(b1 + 12, 0x10000000, true);
  view.setUint32(b1 + 16, 256, true);
  view.setUint32(b1 + 20, 0, true);
  view.setUint32(b1 + 24, 1, true);
  view.setUint32(b1 + 28, 0xe48bff59, true);
  view.setUint32(b1 + 508, 0x0ab16f30, true);

  assert.equal(inspectUf2(buf).ok, true);
  buf.set(new TextEncoder().encode('steadkey-rp2350-zero-2m'), b1 + 64);
  const ok2 = inspectUf2(buf, 2);
  assert.equal(ok2.ok, true);
  assert.equal(ok2.detectedFlashMiB, 2);
  const mismatch4 = inspectUf2(buf, 4);
  assert.equal(mismatch4.ok, false);
  assert.equal(mismatch4.detectedFlashMiB, 2);

  // Missing E10 block fails
  assert.equal(inspectUf2(buf.subarray(512)).ok, false);

  // Wrong family (RP2040) fails
  view.setUint32(b1 + 28, 0xe48bff56, true);
  assert.equal(inspectUf2(buf).ok, false);
});

test('classifyLocalS3Files distinguishes full vs app_only by binary content only', () => {
  const realBoot = new Uint8Array(24576);
  realBoot[0] = 0xe9;
  new DataView(realBoot.buffer).setUint16(12, 9, true);
  const realTable = new Uint8Array(3072);
  realTable[0] = 0xaa;
  realTable[1] = 0x50;
  const realApp = new Uint8Array(8192);
  realApp[0] = 0xe9;
  new DataView(realApp.buffer).setUint16(12, 9, true);
  new DataView(realApp.buffer).setUint32(32, 0xabcd5432, true);

  const files4 = [
    { name: 'bootloader.bin', data: realBoot },
    { name: 'partition-table.bin', data: realTable },
    { name: 'steadkey.bin', data: realApp },
  ];
  const full4 = classifyLocalS3Files(files4, 4, 'full');
  assert.deepEqual(full4.missing, []);
  assert.deepEqual(full4.segments.map(s => s.address), [0x0, 0xf000, 0x10000]);

  const full8 = classifyLocalS3Files(files4, 8, 'full');
  assert.deepEqual(full8.missing, []);
  assert.deepEqual(full8.segments.map(s => s.address), [0, 0xf000, 0x10000]);

  const appOnly = classifyLocalS3Files([{ name: 'steadkey.bin', data: realApp }], 4, 'app_only');
  assert.deepEqual(appOnly.missing, []);
  assert.deepEqual(appOnly.ignored, []);
  assert.deepEqual(appOnly.segments.map(s => s.address), [0x10000]);

  const appOnlyExtra = classifyLocalS3Files(files4, 4, 'app_only');
  assert.deepEqual(appOnlyExtra.missing, []);
  assert.deepEqual(appOnlyExtra.ignored, ['bootloader.bin', 'partition-table.bin']);
  assert.deepEqual(appOnlyExtra.segments.map(s => s.address), [0x10000]);

  // Content-only identification works when files are arbitrarily renamed or swapped
  const renamedFull = classifyLocalS3Files(
    [
      { name: 'c.bin', data: realApp },
      { name: 'a.bin', data: realBoot },
      { name: 'b.bin', data: realTable },
    ],
    4,
    'full',
  );
  assert.deepEqual(renamedFull.missing, []);
  assert.deepEqual(renamedFull.segments.map(s => [s.role, s.name]), [
    ['bootloader', 'a.bin'],
    ['partition_table', 'b.bin'],
    ['app', 'c.bin'],
  ]);

  const renamedAppOnly = classifyLocalS3Files(
    [
      { name: 'bootloader.bin', data: realApp }, // swapped name: actually app!
      { name: 'app.bin', data: realBoot },       // swapped name: actually bootloader!
      { name: 'x.bin', data: realTable },
    ],
    4,
    'app_only',
  );
  assert.deepEqual(renamedAppOnly.missing, []);
  assert.deepEqual(renamedAppOnly.segments.map(s => [s.role, s.name]), [['app', 'bootloader.bin']]);
  assert.deepEqual(renamedAppOnly.ignored, ['app.bin', 'x.bin']);

  // Filename alone must NOT classify invalid/arbitrary data
  const spoofed = classifyLocalS3Files(
    [
      { name: 'bootloader.bin', data: new Uint8Array(100) },
      { name: 'partition-table.bin', data: new Uint8Array(100) },
      { name: 'steadkey.bin', data: new Uint8Array(100) },
    ],
    4,
    'full',
  );
  assert.deepEqual(spoofed.segments, []);
  assert.equal(spoofed.missing.length, 3);
  assert.deepEqual(spoofed.unmatched, ['bootloader.bin', 'partition-table.bin', 'steadkey.bin']);
});

test('manifest validation and lookup work cleanly', () => {
  const m = validateManifest({
    schema_version: 1,
    identities: [
      { id: 'steadkey', label: 'SteadKey' },
      { id: 'compat', label: 'Compat', requires_disclaimer: true },
    ],
    releases: [
      {
        version: 'v0.1.0',
        builds: [
          { board: 'esp32-s3', flash_mib: 4, identity: 'steadkey', signed: false, files: [{ role: 'app', address: 0x10000 }] },
        ],
      },
    ],
  });
  assert.equal(m.valid, true);
  assert.equal(m.identities[1].requires_disclaimer, true);
  assert.ok(findManifestBuild(m, { board: 'esp32-s3', flashMiB: 4, identity: 'steadkey', version: 'v0.1.0', signed: false }));
  assert.equal(findManifestBuild(m, { board: 'esp32-s3', flashMiB: 4, identity: 'steadkey', version: 'v0.1.0', signed: true }), null);
  assert.equal(findManifestBuild(m, { board: 'esp32-s3', flashMiB: 8, identity: 'steadkey', version: 'v0.1.0' }), null);
});

test('ROM safety and flash helpers behave as expected', () => {
  const cleanInfo = { flags: 0, flashCryptCnt: 0, keyPurposes: [0, 0, 0, 0, 0, 0] };
  assert.equal(supportedROM(cleanInfo, false, false), true);
  assert.equal(classifyRomSecurity(cleanInfo, false, false).protectedDevice, false);
  assert.equal(classifyRomSecurity(cleanInfo, false, false).canReadFlash, true);

  // Pure Secure Download Mode
  const sdmOnly = classifyRomSecurity({ ...cleanInfo, flags: SECURITY_FLAGS.SECURE_DOWNLOAD_ENABLE }, true, false);
  assert.equal(sdmOnly.supported, true);
  assert.equal(sdmOnly.secureDownload, true);
  assert.equal(sdmOnly.secureBoot, false);
  assert.equal(sdmOnly.protectedDevice, true);
  assert.equal(sdmOnly.canReadFlash, false);

  // Full SteadKey S3 protection: hmac-root + secure-boot + disable-jtag + secure-download
  const fullProtected = classifyRomSecurity({
    flags: SECURITY_FLAGS.SECURE_BOOT_EN | SECURITY_FLAGS.SECURE_DOWNLOAD_ENABLE | SECURITY_FLAGS.HARD_DIS_JTAG,
    flashCryptCnt: 0,
    keyPurposes: [KEY_PURPOSE.HMAC_UP, KEY_PURPOSE.SECURE_BOOT_DIGEST0, 0, 0, 0, 0],
  }, true, false);
  assert.equal(fullProtected.supported, true);
  assert.equal(fullProtected.secureBoot, true);
  assert.equal(fullProtected.secureDownload, true);
  assert.equal(fullProtected.jtagDisabled, true);
  assert.equal(fullProtected.hmacRoot, true);
  assert.deepEqual(fullProtected.hmacSlots, [0]);
  assert.deepEqual(fullProtected.sbDigestSlots, [1]);

  // Rejected states: inconsistent SB flag, Flash Encryption, XTS_AES key, unknown flag, stub
  assert.equal(supportedROM({ ...cleanInfo, flags: 1 }, false, false), false);
  assert.equal(supportedROM({ ...cleanInfo, flashCryptCnt: 1 }, false, false), false);
  assert.equal(supportedROM({ ...cleanInfo, keyPurposes: [KEY_PURPOSE.XTS_AES_256_KEY_1, 0, 0, 0, 0, 0] }, false, false), false);
  assert.equal(supportedROM({ ...cleanInfo, flags: SECURITY_FLAGS.SECURE_BOOT_AGGRESSIVE_REVOKE }, false, false), false);
  assert.equal(supportedROM(cleanInfo, false, true), false);

  // Baud rate candidates and fallback (auto defaults to second-highest: 1,500,000)
  assert.deepEqual(baudCandidates('auto'), [1500000, 1000000, 921600, 460800, 230400, 115200]);
  assert.deepEqual(baudCandidates('2000000'), [2000000, 1500000, 1000000, 921600, 460800, 230400, 115200]);
  assert.deepEqual(baudCandidates('921600'), [921600, 460800, 230400, 115200]);
  assert.deepEqual(baudCandidates('auto', { below: 921600 }), [460800, 230400, 115200]);
  assert.deepEqual(baudCandidates('115200'), [115200]);
  assert.deepEqual(baudCandidates('auto', { allowFast: false }), [115200]);

  assert.equal(parseFlashSizeString('4MB'), 4);
  assert.equal(parseFlashSizeString('8MB'), 8);
  assert.equal(parseFlashSizeString(undefined), null);

  const asciiHex = '3530d946adfa0377577a66fc6dac7d2c';
  const doubleEncoded = [...asciiHex].map(c => c.charCodeAt(0).toString(16)).join('');
  assert.equal(normalizeMd5Digest(doubleEncoded), asciiHex);
  assert.equal(normalizeMd5Digest(asciiHex.toUpperCase()), asciiHex);

  assert.equal(crc32(new TextEncoder().encode('123456789')), 0xcbf43926);
});

test('verifySbv2Image checks real signed images and rejects tampered bytes', async () => {
  const { existsSync, readFileSync } = await import('node:fs');
  const { fileURLToPath } = await import('node:url');
  const base = fileURLToPath(new URL('../dist/firmware/v0.1.3/esp32-s3-4m-signed/', import.meta.url));
  if (!existsSync(base + 'steadkey.signed.bin')) return;

  const boot = new Uint8Array(readFileSync(base + 'bootloader.signed.bin'));
  const app = new Uint8Array(readFileSync(base + 'steadkey.signed.bin'));

  assert.equal(hasSbv2SignatureSector(app), true);
  const bootRes = await verifySbv2Image(boot, { expectedPubKeyDigest: COMMUNITY_S3_PUBKEY_DIGEST });
  assert.equal(bootRes.ok, true);
  assert.equal(bootRes.signed, true);
  assert.equal(containsBytes(boot.subarray(0, boot.length - 4096), bootRes.pubKeyDigestBytes), true);

  const appRes = await verifySbv2Image(app, { expectedPubKeyDigest: COMMUNITY_S3_PUBKEY_DIGEST });
  assert.equal(appRes.ok, true);
  assert.equal(appRes.pubKeyDigest, bootRes.pubKeyDigest);

  // Wrong expected digest fails
  const wrongKey = await verifySbv2Image(app, { expectedPubKeyDigest: '0'.repeat(64) });
  assert.equal(wrongKey.ok, false);
  assert.equal(wrongKey.signed, true);

  // Tampered image byte fails
  const tampered = app.slice();
  tampered[100] ^= 0x01;
  const tamperedRes = await verifySbv2Image(tampered);
  assert.equal(tamperedRes.ok, false);
  assert.equal(tamperedRes.signed, true);

  // Unsigned buffer reports signed: false
  const unsigned = new Uint8Array(8192);
  const unsignedRes = await verifySbv2Image(unsigned);
  assert.equal(unsignedRes.signed, false);
  assert.equal(unsignedRes.ok, false);
});

test('verifyRp2350Uf2Signature verifies real secp256k1 UF2 and rejects tampering', async () => {
  const { existsSync, readFileSync } = await import('node:fs');
  const { fileURLToPath } = await import('node:url');
  const signedPath = fileURLToPath(
    new URL('../dist/firmware/v0.1.3/rp2350-zero-4m-signed/bluekey-rp2350-zero-signed.uf2', import.meta.url),
  );
  const unsignedPath = fileURLToPath(
    new URL('../dist/firmware/v0.1.3/rp2350-zero-4m/bluekey-rp2350-zero-unsigned.uf2', import.meta.url),
  );
  if (!existsSync(signedPath) || !existsSync(unsignedPath)) return;

  const signedInfo = inspectUf2(new Uint8Array(readFileSync(signedPath)));
  assert.equal(signedInfo.ok, true);
  const okRes = await verifyRp2350Uf2Signature(signedInfo.payload, {
    expectedBootkeyHash: COMMUNITY_RP2350_BOOTKEY_HASH,
  });
  assert.equal(okRes.ok, true);
  assert.equal(okRes.signed, true);
  assert.equal(okRes.bootkeyHash, COMMUNITY_RP2350_BOOTKEY_HASH);

  // Wrong expected BOOTKEY fails
  const wrongKey = await verifyRp2350Uf2Signature(signedInfo.payload, {
    expectedBootkeyHash: '0'.repeat(64),
  });
  assert.equal(wrongKey.ok, false);
  assert.equal(wrongKey.signed, true);

  // Tampered payload byte fails
  const tamperedPayload = signedInfo.payload.slice();
  tamperedPayload[256] ^= 0x01;
  const tamperedRes = await verifyRp2350Uf2Signature(tamperedPayload);
  assert.equal(tamperedRes.ok, false);
  assert.equal(tamperedRes.signed, true);

  // Tampered signature byte fails (flip last byte before HASH_VALUE marker)
  const tamperedSig = signedInfo.payload.slice();
  tamperedSig[0x6da60] ^= 0x01;
  const sigRes = await verifyRp2350Uf2Signature(tamperedSig);
  assert.equal(sigRes.ok, false);
  assert.equal(sigRes.signed, true);

  // Unsigned UF2 reports signed: false
  const unsignedInfo = inspectUf2(new Uint8Array(readFileSync(unsignedPath)));
  assert.equal(unsignedInfo.ok, true);
  const unsignedRes = await verifyRp2350Uf2Signature(unsignedInfo.payload);
  assert.equal(unsignedRes.signed, false);
  assert.equal(unsignedRes.ok, false);
});
