import cors from 'cors';
import express, { Application, Request, Response } from 'express';
import helmet from 'helmet';
import { Server } from 'http';
import { getConfig, getLogger } from './config';
import {
  checkDatabaseHealth,
  connectDatabase,
  disconnectDatabase,
} from './infrastructure/database';
import {
  errorHandler,
  notFoundHandler,
  requestLogger,
  validateCorrelationHeaders,
} from './middleware';

import { authRoutes } from './modules/identity';
import { accountLinkingRoutes } from './modules/identity/routes/account-linking.routes';
import { organizationRoutes } from './modules/organizations';
import { applicationRoutes } from './modules/applications';
import { oauthRoutes } from './modules/oauth';
import { oidcRoutes } from './modules/oidc/routes/oidc.routes';
import { wellKnownRoutes } from './modules/signing';
import { sessionRoutes } from './modules/sessions';
import { loginHistoryRoutes } from './modules/audit';
import { openApiSpec } from './docs/openapi';

export function createApp(): Application {
  const app = express();
  const config = getConfig();

  // Security and parsing middleware
  app.use(
    helmet({
      crossOriginResourcePolicy: { policy: 'cross-origin' },
      crossOriginOpenerPolicy: false,
    }),
  );

  const corsOptions: cors.CorsOptions = {
    origin: (requestOrigin, callback) => {
      // Allow requests with no origin (like curl, server-to-server, mobile apps)
      if (!requestOrigin) {
        return callback(null, true);
      }

      // Always allow all origins in non-production environments
      if (!config.isProduction) {
        return callback(null, true);
      }

      // If wildcard configured in production, dynamically reflect origin for credentials support
      if (config.CORS_ORIGINS.includes('*')) {
        return callback(null, true);
      }

      // Check configured origins
      if (config.CORS_ORIGINS.includes(requestOrigin)) {
        return callback(null, true);
      }

      // Disallow origin gracefully
      return callback(null, false);
    },
    credentials: true,
    methods: ['GET', 'HEAD', 'PUT', 'PATCH', 'POST', 'DELETE', 'OPTIONS'],
    allowedHeaders: [
      'Content-Type',
      'Authorization',
      'urc',
      'unique-reference-code',
      'clienttimestamp',
      'clientTimestamp',
      'x-session-id',
      'Accept',
      'Origin',
      'X-Requested-With',
    ],
    exposedHeaders: ['urc', 'unique-reference-code', 'x-session-id', 'set-cookie'],
    optionsSuccessStatus: 204,
  };

  app.use(cors(corsOptions));
  app.options('*', cors(corsOptions));
  app.use(express.json());
  app.use(express.urlencoded({ extended: true }));

  // Global compulsory headers validation (urc, unique-reference-code, clientTimestamp)
  app.use(validateCorrelationHeaders);

  // Scoped request logger with execution duration & metadata
  app.use(requestLogger);

  // Health check endpoint
  app.get('/health', async (req: Request, res: Response) => {
    if (req.query.detailed === 'true') {
      const dbHealth = await checkDatabaseHealth();
      return res.status(dbHealth.status === 'healthy' ? 200 : 503).json({
        status: dbHealth.status === 'healthy' ? 'ok' : 'degraded',
        database: dbHealth,
      });
    }

    res.status(200).json({ status: 'ok' });
  });

  // OpenAPI Specification endpoint
  app.get('/api/docs/openapi.json', (_req: Request, res: Response) => {
    res.status(200).json(openApiSpec);
  });

  // Well-Known Discovery & JWKS (Epic 15: ALE-BE-044 & ALE-BE-045)
  app.use('/.well-known', wellKnownRoutes);
  app.use('/oauth/.well-known', wellKnownRoutes);
  app.use('/api/v1/oauth/.well-known', wellKnownRoutes);

  // Domain API Routes
  app.use('/api/v1/auth', authRoutes);
  app.use('/api/v1/users/me/identities', accountLinkingRoutes);
  app.use('/api/v1/users/me/sessions', sessionRoutes);
  app.use('/api/v1/users/me/login-history', loginHistoryRoutes);
  app.use('/api/v1/organizations', organizationRoutes);
  app.use('/api/v1/applications', applicationRoutes);
  app.use('/oauth', oauthRoutes);
  app.use('/api/v1/oauth', oauthRoutes);
  app.use('/oidc', oidcRoutes);
  app.use('/api/v1/oidc', oidcRoutes);

  // 404 & Error Handling
  app.use(notFoundHandler);
  app.use(errorHandler);

  return app;
}

export const app = createApp();

let serverInstance: Server | null = null;

export async function startServer(): Promise<Server> {
  const config = getConfig();
  const logger = getLogger();

  try {
    // Connect to database
    await connectDatabase(config.MONGODB_URI);

    // Start HTTP server
    return await new Promise<Server>((resolve, reject) => {
      const server = app.listen(config.PORT, () => {
        logger.info(
          {
            port: config.PORT,
            env: config.NODE_ENV,
          },
          `🚀 Alethia backend running on port ${config.PORT}`,
        );
        serverInstance = server;
        resolve(server);
      });

      server.on('error', (err) => {
        logger.error({ err }, 'Server error');
        reject(err);
      });
    });
  } catch (error) {
    logger.fatal({ err: error }, 'Failed to start server');
    process.exit(1);
  }
}

export async function stopServer(): Promise<void> {
  const logger = getLogger();
  logger.info('Initiating graceful shutdown...');

  if (serverInstance) {
    await new Promise<void>((resolve, reject) => {
      serverInstance!.close((err) => {
        if (err) {
          logger.error({ err }, 'Error closing HTTP server');
          return reject(err);
        }
        logger.info('HTTP server closed.');
        resolve();
      });
    });
    serverInstance = null;
  }

  await disconnectDatabase();
  logger.info('Graceful shutdown completed.');
}

// Graceful shutdown event listeners
const handleTermination = async (signal: string) => {
  const logger = getLogger();
  logger.info(`Received ${signal}. Shutting down gracefully...`);
  try {
    await stopServer();
    process.exit(0);
  } catch (error) {
    logger.error({ err: error }, 'Error during graceful shutdown');
    process.exit(1);
  }
};

process.on('SIGTERM', () => handleTermination('SIGTERM'));
process.on('SIGINT', () => handleTermination('SIGINT'));

// Auto-start server when executed directly
if (require.main === module) {
  startServer().catch((err) => {
    console.error('Fatal startup error:', err);
    process.exit(1);
  });
}
