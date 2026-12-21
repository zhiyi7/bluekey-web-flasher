import assert from 'node:assert/strict';
import test from 'node:test';
import router from '../src/router.mjs';

test('manifest, firmware and missing firmware use the same firmware binding; UI and subpath redirects work', async () => {
  const origin = 'https://flasher.example';
  const seen = [];
  const env = {
    FIRMWARE: { fetch(request) {
      const path = new URL(request.url).pathname;
      seen.push(['firmware', path, request.method]);
      return new Response(request.method === 'HEAD' ? null : 'firmware', {
        status: path.endsWith('missing.bin') ? 404 : 200,
      });
    } },
    ASSETS: { fetch(request) {
      seen.push(['ui', new URL(request.url).pathname, request.method]);
      return new Response('ui');
    } },
  };
  const get = (path, method) => router.fetch(new Request(origin + path, { method }), env);
  assert.equal(await (await get('/manifest.json')).text(), 'firmware');
  assert.equal((await get('/firmware/v1/image.bin', 'HEAD')).status, 200);
  assert.equal((await get('/firmware/v1/missing.bin')).status, 404);
  assert.equal((await get('/firmware/v1/image.bin', 'POST')).status, 405);

  const flashRedirect = await get('/flash?foo=1');
  assert.equal(flashRedirect.status, 301);
  assert.equal(flashRedirect.headers.get('Location'), 'https://flasher.example/flash/?foo=1');

  const manageRedirect = await get('/manage');
  assert.equal(manageRedirect.status, 301);
  assert.equal(manageRedirect.headers.get('Location'), 'https://flasher.example/manage/');

  assert.equal(await (await get('/')).text(), 'ui');
  assert.equal(await (await get('/flash/')).text(), 'ui');
  assert.equal(await (await get('/manage/')).text(), 'ui');
  assert.deepEqual(seen, [
    ['firmware', '/manifest.json', 'GET'],
    ['firmware', '/firmware/v1/image.bin', 'HEAD'],
    ['firmware', '/firmware/v1/missing.bin', 'GET'],
    ['ui', '/', 'GET'],
    ['ui', '/flash/', 'GET'],
    ['ui', '/manage/', 'GET'],
  ]);
});
