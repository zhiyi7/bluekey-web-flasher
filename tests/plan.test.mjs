import test from 'node:test';
import assert from 'node:assert/strict';
import {
  SUPPORTED_BOARDS,
  classifyLocalS3Files,
  findManifestBuild,
  inspectEspAppImage,
  inspectUf2,
  normalizeMd5Digest,
  parseFlashSizeString,
  s3FlashLayout,
  supportedROM,
  validateManifest,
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

test('inspectEspAppImage accepts unsigned BlueKey S3 4 MiB image', () => {
  const img = new Uint8Array(8192);
  const view = new DataView(img.buffer);
  img[0] = 0xe9;
  img[1] = 3;
  view.setUint16(12, 9, true); // esp32s3
  img[23] = 1; // hash appended
  view.setUint32(28, 340, true);
  view.setUint32(32, 0xabcd5432, true);
  img.set(new TextEncoder().encode('1.0.0'), 48);
  img.set(new TextEncoder().encode('BKIM'), 288);
  img[292] = 1; // version
  img[293] = 1; // role
  img[294] = 6; // layoutId for 4 MiB
  img[295] = 0; // reserved
  view.setUint32(296, 4 * 1048576, true);

  const res = inspectEspAppImage(img, 9);
  assert.equal(res.ok, true);
  assert.equal(res.details.isBlueKeyApp, true);
  assert.equal(res.details.minFlashMiB, 4);
  assert.equal(res.details.hasSignatureSector, false);
});

test('inspectEspAppImage rejects 2 MiB BlueKey header', () => {
  const img = new Uint8Array(8192);
  const view = new DataView(img.buffer);
  img[0] = 0xe9;
  img[1] = 1;
  view.setUint16(12, 9, true);
  img[23] = 1;
  view.setUint32(28, 340, true);
  view.setUint32(32, 0xabcd5432, true);
  img.set(new TextEncoder().encode('BKIM'), 288);
  img[292] = 1;
  img[293] = 1;
  img[294] = 4;
  view.setUint32(296, 2 * 1048576, true);

  const res = inspectEspAppImage(img, 9);
  assert.equal(res.ok, false);
});

test('inspectUf2 validates RP2350 family and blocks', () => {
  const block = new Uint8Array(512);
  const view = new DataView(block.buffer);
  view.setUint32(0, 0x0a324655, true);
  view.setUint32(4, 0x9e5d5157, true);
  view.setUint32(8, 0x2000, true);
  view.setUint32(28, 0xe48bff59, true);
  view.setUint32(508, 0x0ab16f30, true);
  assert.equal(inspectUf2(block).ok, true);
  block.set(new TextEncoder().encode('bluekey-rp2350-zero-2m'), 64);
  assert.equal(inspectUf2(block, 2).ok, true);
  assert.equal(inspectUf2(block, 4).ok, false);

  view.setUint32(28, 0xe48bff56, true); // RP2040
  assert.equal(inspectUf2(block).ok, false);
});

test('classifyLocalS3Files distinguishes full vs app_only for 4 and 8 MiB', () => {
  const dummyApp = new Uint8Array(4096);
  dummyApp[0] = 0xe9;
  const files4 = [
    { name: 'bootloader.bin', data: new Uint8Array(100) },
    { name: 'partition-table.bin', data: new Uint8Array(100) },
    { name: 'bluekey.bin', data: dummyApp },
  ];
  const full4 = classifyLocalS3Files(files4, 4, 'full');
  assert.deepEqual(full4.missing, []);
  assert.deepEqual(full4.segments.map(s => s.address), [0x0, 0xf000, 0x10000]);

  const full8 = classifyLocalS3Files(files4, 8, 'full');
  assert.deepEqual(full8.missing, []);
  assert.deepEqual(full8.segments.map(s => s.address), [0, 0xf000, 0x10000]);

  const appOnly = classifyLocalS3Files([{ name: 'bluekey.bin', data: dummyApp }], 4, 'app_only');
  assert.deepEqual(appOnly.missing, []);
  assert.deepEqual(appOnly.segments.map(s => s.address), [0x10000]);
});

test('manifest validation and lookup work cleanly', () => {
  const m = validateManifest({
    schema_version: 1,
    identities: [
      { id: 'bluekey', label: 'BlueKey' },
      { id: 'compat', label: 'Compat', requires_disclaimer: true },
    ],
    releases: [
      {
        version: 'v0.1.0',
        builds: [
          { board: 'esp32-s3', flash_mib: 4, identity: 'bluekey', signed: false, files: [{ role: 'app', address: 0x10000 }] },
        ],
      },
    ],
  });
  assert.equal(m.valid, true);
  assert.equal(m.identities[1].requires_disclaimer, true);
  assert.ok(findManifestBuild(m, { board: 'esp32-s3', flashMiB: 4, identity: 'bluekey', version: 'v0.1.0', signed: false }));
  assert.equal(findManifestBuild(m, { board: 'esp32-s3', flashMiB: 4, identity: 'bluekey', version: 'v0.1.0', signed: true }), null);
  assert.equal(findManifestBuild(m, { board: 'esp32-s3', flashMiB: 8, identity: 'bluekey', version: 'v0.1.0' }), null);
});

test('ROM safety and flash helpers behave as expected', () => {
  const cleanInfo = { flags: 0, flashCryptCnt: 0, keyPurposes: [0, 0, 0, 0, 0, 0] };
  assert.equal(supportedROM(cleanInfo, false, false), true);
  assert.equal(supportedROM({ ...cleanInfo, flags: 1 }, false, false), false);
  assert.equal(supportedROM({ ...cleanInfo, flashCryptCnt: 1 }, false, false), false);
  assert.equal(supportedROM(cleanInfo, false, true), false);

  assert.equal(parseFlashSizeString('4MB'), 4);
  assert.equal(parseFlashSizeString('8MB'), 8);
  assert.equal(parseFlashSizeString(undefined), null);

  const asciiHex = '3530d946adfa0377577a66fc6dac7d2c';
  const doubleEncoded = [...asciiHex].map(c => c.charCodeAt(0).toString(16)).join('');
  assert.equal(normalizeMd5Digest(doubleEncoded), asciiHex);
  assert.equal(normalizeMd5Digest(asciiHex.toUpperCase()), asciiHex);
});
