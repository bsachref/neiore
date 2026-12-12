import { createHash } from 'crypto';
import { createServer, IncomingMessage, Server } from 'http';
import { AddressInfo } from 'net';

/** Minimal OAuth2 provider: token + profile endpoints (the browser steps are driven by the test). */
export class FakeProvider {
  server!: Server;
  base = '';
  challenge = '';
  clientId = 'client-1';
  tokenRequests: URLSearchParams[] = [];

  async start() {
    this.server = createServer(async (req, res) => {
      const url = new URL(req.url!, this.base);
      res.setHeader('content-type', 'application/json');
      if (url.pathname === '/token') {
        const params = new URLSearchParams(await readBody(req));
        this.tokenRequests.push(params);
        const verifier = params.get('code_verifier');
        if (
          this.challenge &&
          createHash('sha256')
            .update(verifier ?? '')
            .digest('base64url') !== this.challenge
        ) {
          res.statusCode = 400;
          return res.end(
            JSON.stringify({
              error: 'invalid_grant',
              error_description: 'PKCE verification failed',
            }),
          );
        }
        return res.end(
          JSON.stringify({
            access_token: 'access-1',
            refresh_token: 'refresh-1',
            token_type: 'Bearer',
          }),
        );
      }
      if (url.pathname === '/me') {
        if (req.headers.authorization !== 'Bearer access-1') {
          res.statusCode = 401;
          return res.end('{}');
        }
        return res.end(
          JSON.stringify({
            id: 42,
            email: 'ada@example.com',
            name: 'Ada',
            preferred_username: 'ada',
          }),
        );
      }
      res.statusCode = 404;
      res.end('{}');
    });
    await new Promise<void>((resolve) => this.server.listen(0, '127.0.0.1', resolve));
    this.base = `http://127.0.0.1:${(this.server.address() as AddressInfo).port}`;
  }
  stop() {
    return new Promise((resolve) => this.server.close(resolve));
  }
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (c) => (data += c));
    req.on('end', () => resolve(data));
  });
}
