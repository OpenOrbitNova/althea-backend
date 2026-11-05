import mongoose from 'mongoose';
import { getLogger } from '../../config';

let isConnected = false;

export async function connectDatabase(uri: string): Promise<typeof mongoose> {
  const logger = getLogger();

  if (isConnected) {
    logger.info('Database connection already established.');
    return mongoose;
  }

  mongoose.connection.on('connected', () => {
    isConnected = true;
    logger.info('MongoDB connected successfully.');
  });

  mongoose.connection.on('error', (err) => {
    logger.error({ err }, 'MongoDB connection error.');
  });

  mongoose.connection.on('disconnected', () => {
    isConnected = false;
    logger.warn('MongoDB disconnected.');
  });

  try {
    logger.info(
      { uri: uri.replace(/\/\/([^:]+):([^@]+)@/, '//$1:****@') },
      'Connecting to MongoDB...',
    );
    const conn = await mongoose.connect(uri, {
      serverSelectionTimeoutMS: 5000,
      connectTimeoutMS: 10000,
    });
    isConnected = true;
    return conn;
  } catch (error) {
    logger.error({ err: error }, 'Failed to connect to MongoDB.');
    throw error;
  }
}

export async function disconnectDatabase(): Promise<void> {
  const logger = getLogger();
  if (!isConnected && mongoose.connection.readyState === 0) {
    return;
  }

  try {
    logger.info('Closing MongoDB connection...');
    await mongoose.disconnect();
    isConnected = false;
    logger.info('MongoDB connection closed.');
  } catch (error) {
    logger.error({ err: error }, 'Error while disconnecting MongoDB.');
    throw error;
  }
}

export function isDatabaseConnected(): boolean {
  return mongoose.connection.readyState === 1;
}

export { mongoose };
