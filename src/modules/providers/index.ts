export * from './types';
export * from './interfaces';
export * from './errors';
export * from './registry';
export * from './models';
export * from './dtos';
export * from './services';
export * from './controllers';
export * from './routes';
export * from './google';
export * from './github';

import { providerRegistry } from './registry';
import { googleProvider } from './google';
import { githubProvider } from './github';

// Register built-in providers
if (!providerRegistry.has('GOOGLE')) {
  providerRegistry.register(googleProvider);
}

if (!providerRegistry.has('GITHUB')) {
  providerRegistry.register(githubProvider);
}

