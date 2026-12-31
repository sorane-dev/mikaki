// Isolated OIDF conformance stub: this conformance deployment releases no Vault profile claims.
export default {
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (request.method === 'POST' && url.pathname === '/internal/claims/name') {
      return new Response(null, { status: 204 });
    }
    return new Response(null, { status: 404 });
  },
};
