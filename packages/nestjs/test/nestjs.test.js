// The NestJS module on both platforms, driven by the real client over real HTTP.
import 'reflect-metadata';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Body, Controller, All, Get, Headers, HttpCode, Module, Req, Res } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { FastifyAdapter } from '@nestjs/platform-fastify';
import { VeilgateModule } from '../src/index.js';
import { TOKEN, client, conformance, lockout } from '../../server/test/helpers.js';

// Plain-JavaScript equivalents of the usual TypeScript decorators.
const method = (decorator, name, ...params) => (cls) => {
  params.forEach((p, i) => p(cls.prototype, name, i));
  decorator(cls.prototype, name, Object.getOwnPropertyDescriptor(cls.prototype, name));
};

class ApiController {
  echo(body, auth, contentType, req) {
    const url = req.originalUrl ?? req.url;
    return { method: req.method, query: url.includes('?') ? url.slice(url.indexOf('?')) : '', auth: auth || null, contentType: contentType || null, body: body && Object.keys(body).length ? body : null };
  }
  text(res) { res.header('Content-Type', 'text/plain; charset=utf-8'); return 'plain 텍스트'; }
  empty() {}
  secret() { return { secret: 'pineapple' }; }
  teapot() { return { error: 'teapot' }; }
}
method(All('echo'), 'echo', Body(), Headers('authorization'), Headers('content-type'), Req())(ApiController);
method(HttpCode(200), 'echo')(ApiController);
method(Get('text'), 'text', Res({ passthrough: true }))(ApiController);
method(Get('empty'), 'empty')(ApiController); method(HttpCode(204), 'empty')(ApiController);
method(Get('secret'), 'secret')(ApiController);
method(Get('teapot'), 'teapot')(ApiController); method(HttpCode(418), 'teapot')(ApiController);
Controller('api')(ApiController);

function appModule(veilgateModule) {
  class AppModule {}
  Module({ imports: [veilgateModule], controllers: [ApiController] })(AppModule);
  return AppModule;
}
const options = { token: TOKEN, protectedPaths: ['/api/secret'] };

async function start(module, adapter) {
  const app = adapter ? await NestFactory.create(module, adapter, { logger: false }) : await NestFactory.create(module, { logger: false });
  await app.listen(0, '127.0.0.1');
  const { port } = app.getHttpServer().address();
  return { app, base: `http://127.0.0.1:${port}` };
}

test('NestJS on Express', async (t) => {
  const { app, base } = await start(appModule(VeilgateModule.forRoot(options)));
  t.after(() => app.close());
  await conformance(t, base);
  await lockout(t, base);
});

test('NestJS on Fastify', async (t) => {
  const { app, base } = await start(appModule(VeilgateModule.forRoot(options)), new FastifyAdapter());
  t.after(() => app.close());
  await conformance(t, base);
  await lockout(t, base);
});

test('forRootAsync and enabled: false', async (t) => {
  const on = await start(appModule(VeilgateModule.forRootAsync({ useFactory: async () => options })));
  t.after(() => on.app.close());
  assert.deepEqual(await client(on.base).tunnel.get('/api/secret'), { secret: 'pineapple' });

  const off = await start(appModule(VeilgateModule.forRoot({ enabled: false })));
  t.after(() => off.app.close());
  assert.equal((await fetch(`${off.base}/pq/hello`, { method: 'POST' })).status, 404);
  assert.equal((await fetch(`${off.base}/api/secret`)).status, 200);
});
