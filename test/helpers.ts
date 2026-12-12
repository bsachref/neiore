import { INestApplication, Module, ModuleMetadata } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import * as jwt from 'jsonwebtoken';

export const SECRET = 's3cr3t-'.repeat(8); // 56 chars
export const REFRESH_SECRET = 'r3fr3sh-'.repeat(8);

export interface TestApp {
  app: INestApplication;
  url: string;
  request: (
    path: string,
    init?: RequestOptions,
  ) => Promise<{ status: number; body: any; headers: Headers }>;
  close: () => Promise<void>;
}

export interface RequestOptions {
  method?: string;
  token?: string;
  headers?: Record<string, string>;
  body?: unknown;
}

export async function bootApp(metadata: ModuleMetadata): Promise<TestApp> {
  @Module(metadata)
  class TestAppModule {}

  const moduleRef = await Test.createTestingModule({ imports: [TestAppModule] }).compile();
  const app = moduleRef.createNestApplication();
  await app.init();
  await app.listen(0, '127.0.0.1');
  const url = await app.getUrl();

  return {
    app,
    url,
    close: () => app.close(),
    request: async (path, init = {}) => {
      const headers: Record<string, string> = { ...(init.headers ?? {}) };
      if (init.token) headers.authorization = `Bearer ${init.token}`;
      if (init.body !== undefined) headers['content-type'] = 'application/json';
      const response = await fetch(url.replace('[::1]', '127.0.0.1') + path, {
        method: init.method ?? 'GET',
        headers,
        body: init.body === undefined ? undefined : JSON.stringify(init.body),
        redirect: 'manual',
      });
      const text = await response.text();
      let body: any = text;
      try {
        body = JSON.parse(text);
      } catch {
        /* plain text */
      }
      return { status: response.status, body, headers: response.headers };
    },
  };
}

export function signHs(
  claims: Record<string, unknown> = {},
  options: jwt.SignOptions = {},
  secret = SECRET,
): string {
  return jwt.sign({ sub: 'u1', roles: ['user'], ...claims }, secret, {
    expiresIn: '5m',
    ...options,
  });
}
