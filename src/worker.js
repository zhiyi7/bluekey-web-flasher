const PUBLIC_MANIFEST_KEY = 'manifests/bluekey.json';
const EXTRA_MANIFEST_KEY = 'manifests/compat.json';

function mergeManifests(primary, extra) {
  const base = primary && typeof primary === 'object' ? primary : {
    schema_version: 1,
    updated_at: null,
    default_channel: 'stable',
    identities: [],
    releases: [],
  };

  if (!extra || typeof extra !== 'object') {
    return base;
  }

  const identities = [...(Array.isArray(base.identities) ? base.identities : [])];
  const seenIds = new Set(identities.map(i => i?.id));
  for (const item of Array.isArray(extra.identities) ? extra.identities : []) {
    if (item && !seenIds.has(item.id)) {
      identities.push(item);
      seenIds.add(item.id);
    }
  }

  const releaseMap = new Map();
  for (const rel of Array.isArray(base.releases) ? base.releases : []) {
    if (!rel?.version) continue;
    releaseMap.set(rel.version, { ...rel, builds: [...(Array.isArray(rel.builds) ? rel.builds : [])] });
  }
  for (const rel of Array.isArray(extra.releases) ? extra.releases : []) {
    if (!rel?.version) continue;
    if (!releaseMap.has(rel.version)) {
      releaseMap.set(rel.version, { ...rel, builds: [...(Array.isArray(rel.builds) ? rel.builds : [])] });
    } else {
      const target = releaseMap.get(rel.version);
      const extraBuilds = Array.isArray(rel.builds) ? rel.builds : [];
      target.builds.push(...extraBuilds);
    }
  }

  const updatedAt = [base.updated_at, extra.updated_at].filter(Boolean).sort().pop() || null;

  return {
    schema_version: base.schema_version || 1,
    updated_at: updatedAt,
    default_channel: base.default_channel || 'stable',
    note_i18n: base.note_i18n || extra.note_i18n || undefined,
    identities,
    releases: Array.from(releaseMap.values()),
  };
}

async function readJsonFromR2(bucket, key) {
  const obj = await bucket.get(key);
  if (!obj) return null;
  return obj.json();
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const { pathname } = url;

    if (pathname === '/manifest.json') {
      if (request.method !== 'GET' && request.method !== 'HEAD') {
        return new Response('Method Not Allowed', { status: 405 });
      }
      const [primary, extra] = await Promise.all([
        readJsonFromR2(env.FIRMWARE_BUCKET, PUBLIC_MANIFEST_KEY),
        readJsonFromR2(env.FIRMWARE_BUCKET, EXTRA_MANIFEST_KEY),
      ]);
      const merged = mergeManifests(primary, extra);
      return new Response(request.method === 'HEAD' ? null : JSON.stringify(merged, null, 2) + '\n', {
        status: 200,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store, max-age=0',
          'X-Content-Type-Options': 'nosniff',
        },
      });
    }

    if (pathname.startsWith('/firmware/')) {
      if (request.method !== 'GET' && request.method !== 'HEAD') {
        return new Response('Method Not Allowed', { status: 405 });
      }
      const key = pathname.slice(1); // strip leading "/"
      if (key.includes('..') || !key.startsWith('firmware/')) {
        return new Response('Bad Request', { status: 400 });
      }
      const obj = request.method === 'HEAD'
        ? await env.FIRMWARE_BUCKET.head(key)
        : await env.FIRMWARE_BUCKET.get(key);
      if (!obj) {
        return new Response('Not Found', { status: 404 });
      }
      const headers = new Headers();
      obj.writeHttpMetadata(headers);
      headers.set('ETag', obj.httpEtag);
      headers.set('Content-Type', headers.get('Content-Type') || 'application/octet-stream');
      headers.set('Cache-Control', 'public, max-age=31536000, immutable');
      headers.set('X-Content-Type-Options', 'nosniff');
      return new Response(request.method === 'HEAD' ? null : obj.body, { status: 200, headers });
    }

    return env.ASSETS.fetch(request);
  },
};

export { mergeManifests };
