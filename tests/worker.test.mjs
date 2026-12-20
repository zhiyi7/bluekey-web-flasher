import test from 'node:test';
import assert from 'node:assert/strict';
import worker, { mergeManifests } from '../src/worker.js';

function fakeBucket(entries) {
  return {
    async get(key) {
      if (!(key in entries)) return null;
      const val = entries[key];
      return {
        body: val,
        httpEtag: '"etag"',
        writeHttpMetadata(headers) {
          headers.set('Content-Type', 'application/octet-stream');
        },
        async json() {
          return JSON.parse(val);
        },
      };
    },
    async head(key) {
      if (!(key in entries)) return null;
      return {
        httpEtag: '"etag"',
        writeHttpMetadata(headers) {
          headers.set('Content-Type', 'application/octet-stream');
        },
      };
    },
  };
}

test('mergeManifests combines primary and optional extra manifests cleanly', () => {
  const merged = mergeManifests(
    {
      schema_version: 1,
      updated_at: '2026-12-20T00:00:00Z',
      identities: [{ id: 'bluekey', label: 'BlueKey' }],
      releases: [{ version: 'v0.1.3', builds: [{ board: 'esp32-s3', identity: 'bluekey' }] }],
    },
    {
      schema_version: 1,
      updated_at: '2026-12-21T00:00:00Z',
      identities: [
        { id: 'bluekey', label: 'Dup' },
        { id: 'extra', label: 'Extra', requires_disclaimer: true },
      ],
      releases: [{ version: 'v0.1.3', builds: [{ board: 'esp32-s3', identity: 'extra' }] }],
    },
  );
  assert.equal(merged.identities.length, 2);
  assert.equal(merged.releases.length, 1);
  assert.equal(merged.releases[0].builds.length, 2);
  assert.equal(merged.updated_at, '2026-12-21T00:00:00Z');
});

test('worker serves merged manifest, streams firmware, and falls through UI to ASSETS', async () => {
  let assetCalled = false;
  const env = {
    FIRMWARE_BUCKET: fakeBucket({
      'manifests/bluekey.json': JSON.stringify({
        schema_version: 1,
        identities: [{ id: 'bluekey', label: 'BlueKey' }],
        releases: [{ version: 'v0.1.3', builds: [] }],
      }),
      'firmware/v0.1.3/test.bin': new Uint8Array([1, 2, 3]),
    }),
    ASSETS: {
      async fetch() {
        assetCalled = true;
        return new Response('UI', { status: 200 });
      },
    },
  };

  const mResp = await worker.fetch(new Request('https://example.com/manifest.json'), env);
  assert.equal(mResp.status, 200);
  assert.equal((await mResp.json()).identities[0].id, 'bluekey');

  const fResp = await worker.fetch(new Request('https://example.com/firmware/v0.1.3/test.bin'), env);
  assert.equal(fResp.status, 200);
  assert.equal(fResp.headers.get('Cache-Control'), 'public, max-age=31536000, immutable');

  const missResp = await worker.fetch(new Request('https://example.com/firmware/v0.1.3/missing.bin'), env);
  assert.equal(missResp.status, 404);

  const uiResp = await worker.fetch(new Request('https://example.com/'), env);
  assert.equal(uiResp.status, 200);
  assert.equal(assetCalled, true);
});
