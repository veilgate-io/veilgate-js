// Veilgate for NestJS, on the Express or the Fastify platform.
//
//   @Module({ imports: [VeilgateModule.forRoot({ token: process.env.VEILGATE_TOKEN })] })
//   export class AppModule {}
//
// The tunnel is installed on the HTTP adapter before Nest registers its routes, so controllers,
// guards, pipes and interceptors see an ordinary request.
import { Inject, Module } from '@nestjs/common';
import { HttpAdapterHost } from '@nestjs/core';
import { VeilgateEngine, veilgate, attachFastify } from '@veilgate-io/server';

export const VEILGATE_OPTIONS = 'VEILGATE_OPTIONS';

export class VeilgateModule {
  constructor(adapterHost, options) {
    this.adapterHost = adapterHost;
    this.options = options;
  }

  // Called by Nest while it sets up middleware, which is before the routes are registered.
  configure() {
    const engine = new VeilgateEngine(this.options);
    if (!engine.enabled) return;
    const adapter = this.adapterHost.httpAdapter;
    if (adapter.getType() === 'fastify') attachFastify(adapter.getInstance(), engine);
    else adapter.use(veilgate(engine));
  }

  /** @param {import('@veilgate-io/server').VeilgateOptions} options */
  static forRoot(options) {
    return { module: VeilgateModule, providers: [{ provide: VEILGATE_OPTIONS, useValue: options }] };
  }

  /** Options from a factory, e.g. `{ imports: [ConfigModule], inject: [ConfigService], useFactory: (c) => ({...}) }`. */
  static forRootAsync({ imports = [], inject = [], useFactory }) {
    return { module: VeilgateModule, imports, providers: [{ provide: VEILGATE_OPTIONS, inject, useFactory }] };
  }
}
Inject(HttpAdapterHost)(VeilgateModule, undefined, 0);
Inject(VEILGATE_OPTIONS)(VeilgateModule, undefined, 1);
Module({})(VeilgateModule);
