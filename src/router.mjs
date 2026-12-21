export default {
  fetch(request, env) {
    const url = new URL(request.url);
    const { pathname } = url;
    if (pathname === '/manifest.json' || pathname.startsWith('/firmware/')) {
      if (request.method !== 'GET' && request.method !== 'HEAD') {
        return new Response('Method Not Allowed', { status: 405, headers: { Allow: 'GET, HEAD' } });
      }
      return env.FIRMWARE.fetch(request);
    }
    if (pathname === '/flash' || pathname === '/manage') {
      url.pathname = pathname + '/';
      return Response.redirect(url.toString(), 301);
    }
    return env.ASSETS.fetch(request);
  },
};
