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

import { providerRegistry } from './registry';
import { googleProvider } from './google';

// Register built-in providers
if (!providerRegistry.has('GOOGLE')) {
  providerRegistry.register(googleProvider);
}

