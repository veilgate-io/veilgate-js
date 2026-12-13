import type { DynamicModule, ModuleMetadata, NestModule } from '@nestjs/common';
import type { VeilgateOptions } from '@veilgate-io/server';

export type { VeilgateOptions, SessionStore, SessionData } from '@veilgate-io/server';

/** Injection token of the options object. */
export declare const VEILGATE_OPTIONS: string;

export interface VeilgateAsyncOptions extends Pick<ModuleMetadata, 'imports'> {
  /** Providers passed to `useFactory`, in order. */
  inject?: any[];
  useFactory: (...args: any[]) => VeilgateOptions | Promise<VeilgateOptions>;
}

export declare class VeilgateModule implements NestModule {
  configure(): void;
  static forRoot(options: VeilgateOptions): DynamicModule;
  static forRootAsync(options: VeilgateAsyncOptions): DynamicModule;
}
