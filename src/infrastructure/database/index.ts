import mongoose from 'mongoose';
import { getConfig, getLogger } from '../../config';

let isConnected = false;
let isConnecting = false;

export interface DatabaseHealthResult {
  status: 'healthy' | 'unhealthy';
  readyState: 'connected' | 'connecting' | 'disconnecting' | 'disconnected';
  latencyMs?: number;
  poolSize?: number;
  error?: string;
}

export function getMongooseOptions(): mongoose.ConnectOptions {
  const config = getConfig();

  return {
    maxPoolSize: config.MONGODB_MAX_POOL_SIZE,
    minPoolSize: config.MONGODB_MIN_POOL_SIZE,
    connectTimeoutMS: config.MONGODB_CONNECT_TIMEOUT_MS,
    serverSelectionTimeoutMS: config.MONGODB_SERVER_SELECTION_TIMEOUT_MS,
    maxIdleTimeMS: 30000,
    retryWrites: true,
    retryReads: true,
    autoIndex: config.MONGODB_AUTO_INDEX,
  };
}

function registerConnectionEvents(): void {
  const logger = getLogger();

  mongoose.connection.on('connected', () => {
    isConnected = true;
    isConnecting = false;
    logger.info('MongoDB connection pool established.');
  });

  mongoose.connection.on('open', () => {
    logger.info('MongoDB connection ready for operations.');
  });

  mongoose.connection.on('error', (err) => {
    isConnected = false;
    isConnecting = false;
    logger.error({ err }, 'MongoDB connection error.');
  });

  mongoose.connection.on('disconnected', () => {
    isConnected = false;
    logger.warn('MongoDB connection lost or closed.');
  });

  mongoose.connection.on('reconnected', () => {
    isConnected = true;
    logger.info('MongoDB reconnected successfully.');
  });

  mongoose.connection.on('close', () => {
    isConnected = false;
    isConnecting = false;
    logger.info('MongoDB connection cleanly closed.');
  });
}

// Register event listeners once
registerConnectionEvents();

export async function connectDatabase(
  customUri?: string,
  customOptions?: mongoose.ConnectOptions,
  retryOptions?: { maxRetries?: number; initialDelayMs?: number },
): Promise<typeof mongoose> {
  const logger = getLogger();
  const config = getConfig();
  const uri = customUri ?? config.MONGODB_URI;
  const options = customOptions ?? getMongooseOptions();

  if (isConnected && mongoose.connection.readyState === 1) {
    logger.info('Database connection already established.');
    return mongoose;
  }

  if (isConnecting) {
    logger.info('Database connection already in progress, waiting...');
    return mongoose;
  }

  isConnecting = true;
  const maxRetries = retryOptions?.maxRetries ?? config.MONGODB_MAX_RETRIES;
  let currentDelay = retryOptions?.initialDelayMs ?? config.MONGODB_RETRY_INTERVAL_MS;

  const maskedUri = uri.replace(/\/\/([^:]+):([^@]+)@/, '//$1:****@');

  for (let attempt = 1; attempt <= maxRetries; attempt++) {
    try {
      logger.info(
        {
          attempt,
          maxRetries,
          poolSize: { min: options.minPoolSize, max: options.maxPoolSize },
          uri: maskedUri,
        },
        `Connecting to MongoDB (attempt ${attempt}/${maxRetries})...`,
      );

      const conn = await mongoose.connect(uri, options);
      isConnected = true;
      isConnecting = false;
      logger.info('MongoDB connected successfully.');
      return conn;
    } catch (error) {
      logger.warn(
        {
          err: error,
          attempt,
          maxRetries,
          nextRetryDelayMs: attempt < maxRetries ? currentDelay : null,
        },
        `Failed to connect to MongoDB on attempt ${attempt}/${maxRetries}.`,
      );

      if (attempt === maxRetries) {
        isConnected = false;
        isConnecting = false;
        logger.fatal(
          { err: error, attempts: maxRetries },
          'Exhausted all MongoDB connection retry attempts.',
        );
        throw error;
      }

      await new Promise((resolve) => setTimeout(resolve, currentDelay));
      currentDelay = Math.min(currentDelay * 2, 10000);
    }
  }

  isConnecting = false;
  throw new Error('Failed to connect to MongoDB');
}

export async function disconnectDatabase(): Promise<void> {
  const logger = getLogger();

  if (mongoose.connection.readyState === 0) {
    isConnected = false;
    isConnecting = false;
    return;
  }

  try {
    logger.info('Gracefully terminating MongoDB connection pool...');
    await mongoose.disconnect();
    isConnected = false;
    isConnecting = false;
    logger.info('MongoDB connection pool cleanly terminated.');
  } catch (error) {
    logger.error({ err: error }, 'Error while gracefully disconnecting MongoDB.');
    throw error;
  }
}

export function isDatabaseConnected(): boolean {
  return mongoose.connection.readyState === 1;
}

export async function checkDatabaseHealth(): Promise<DatabaseHealthResult> {
  const readyStateMap: Record<
    number,
    'connected' | 'connecting' | 'disconnecting' | 'disconnected'
  > = {
    0: 'disconnected',
    1: 'connected',
    2: 'connecting',
    3: 'disconnecting',
    99: 'disconnected',
  };

  const readyState = readyStateMap[mongoose.connection.readyState] ?? 'disconnected';

  if (mongoose.connection.readyState !== 1 || !mongoose.connection.db) {
    return {
      status: 'unhealthy',
      readyState,
      error: `Database is not connected (current state: ${readyState})`,
    };
  }

  try {
    const start = process.hrtime.bigint();
    await mongoose.connection.db.admin().ping();
    const elapsedNs = process.hrtime.bigint() - start;
    const latencyMs = Number(elapsedNs) / 1_000_000;

    return {
      status: 'healthy',
      readyState: 'connected',
      latencyMs: Math.round(latencyMs * 100) / 100,
    };
  } catch (err) {
    return {
      status: 'unhealthy',
      readyState: 'connected',
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function syncAllIndexes(
  customModels?: Array<{ modelName: string; syncIndexes: () => Promise<unknown> }>,
): Promise<void> {
  const logger = getLogger();
  const models =
    customModels ??
    (Object.values(mongoose.models) as unknown as Array<{
      modelName: string;
      syncIndexes: () => Promise<unknown>;
    }>);

  logger.info(`Synchronizing database indexes for ${models.length} registered models...`);

  for (const model of models) {
    try {
      await model.syncIndexes();
      logger.info(`Synced indexes for model: ${model.modelName}`);
    } catch (err) {
      logger.error(
        { err, modelName: model.modelName },
        `Failed to sync indexes for model: ${model.modelName}`,
      );
      throw err;
    }
  }

  logger.info('All database indexes synchronized successfully.');
}

export * from './models';
export { mongoose };
