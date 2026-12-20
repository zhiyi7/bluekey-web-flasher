export default {
  fetch(request, env) {
    const { pathname } = new URL(request.url);
    if (pathname === '/manifest.json' || pathname.startsWith('/firmware/')) {
      if (request.method !== 'GET' && request.method !== 'HEAD') {
        return new Response('Method Not Allowed', { status: 405, headers: { Allow: 'GET, HEAD' } });
      }
      return env.FIRMWARE.fetch(request);
    }
    return env.ASSETS.fetch(request);
  },
};
