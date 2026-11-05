import { describe, it, expect, vi, beforeEach } from 'vitest';
import mongoose from 'mongoose';
import {
  connectDatabase,
  disconnectDatabase,
  isDatabaseConnected,
  checkDatabaseHealth,
  getMongooseOptions,
  syncAllIndexes,
} from '../../src/infrastructure/database';

describe('ALE-BE-005: MongoDB Infrastructure', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  describe('Connection Pooling & Configuration', () => {
    it('should generate valid Mongoose options with pool sizing and retry options', () => {
      const options = getMongooseOptions();
      expect(options.maxPoolSize).toBeGreaterThanOrEqual(1);
      expect(options.minPoolSize).toBeGreaterThanOrEqual(0);
      expect(options.retryWrites).toBe(true);
      expect(options.retryReads).toBe(true);
      expect(options.connectTimeoutMS).toBeGreaterThanOrEqual(1000);
      expect(options.serverSelectionTimeoutMS).toBeGreaterThanOrEqual(1000);
      expect(options.maxIdleTimeMS).toBe(30000);
    });
  });

  describe('Connection & Retry Handling', () => {
    it('should successfully connect to MongoDB on first attempt', async () => {
      vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(0);
      const mockConnect = vi
        .spyOn(mongoose, 'connect')
        .mockResolvedValue(mongoose as unknown as typeof mongoose);

      const conn = await connectDatabase('mongodb://localhost:27017/test-aletheia');
      expect(mockConnect).toHaveBeenCalledTimes(1);
      expect(conn).toBe(mongoose);
    });

    it('should retry on connection failure and succeed on subsequent attempt', async () => {
      vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(0);
      const mockConnect = vi
        .spyOn(mongoose, 'connect')
        .mockRejectedValueOnce(new Error('Connection timed out'))
        .mockResolvedValueOnce(mongoose as unknown as typeof mongoose);

      const conn = await connectDatabase('mongodb://localhost:27017/test-retry', undefined, {
        maxRetries: 2,
        initialDelayMs: 10,
      });
      expect(mockConnect).toHaveBeenCalledTimes(2);
      expect(conn).toBe(mongoose);
    });

    it('should throw when all connection attempts are exhausted', async () => {
      vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(0);
      vi.spyOn(mongoose, 'connect').mockRejectedValue(new Error('Host unreachable'));

      await expect(
        connectDatabase('mongodb://localhost:27017/test-fail', undefined, {
          maxRetries: 2,
          initialDelayMs: 10,
        }),
      ).rejects.toThrowError(/Host unreachable/);
    });
  });

  describe('Graceful Shutdown', () => {
    it('should gracefully disconnect MongoDB connection pool', async () => {
      vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
      const mockDisconnect = vi.spyOn(mongoose, 'disconnect').mockResolvedValue();

      await disconnectDatabase();
      expect(mockDisconnect).toHaveBeenCalledTimes(1);
    });

    it('should report database connection state accurately', () => {
      vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
      expect(isDatabaseConnected()).toBe(true);

      vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(0);
      expect(isDatabaseConnected()).toBe(false);
    });
  });

  describe('Database Health Check', () => {
    it('should report healthy when database responds to ping command', async () => {
      vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
      const mockPing = vi.fn().mockResolvedValue({ ok: 1 });
      (
        mongoose.connection as unknown as { db: { admin: () => { ping: () => Promise<unknown> } } }
      ).db = {
        admin: () => ({ ping: mockPing }),
      };

      const health = await checkDatabaseHealth();
      expect(health.status).toBe('healthy');
      expect(health.readyState).toBe('connected');
      expect(health.latencyMs).toBeDefined();
    });

    it('should report unhealthy when database connection is closed', async () => {
      vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(0);

      const health = await checkDatabaseHealth();
      expect(health.status).toBe('unhealthy');
      expect(health.readyState).toBe('disconnected');
    });

    it('should report unhealthy when ping throws an error', async () => {
      vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
      (
        mongoose.connection as unknown as { db: { admin: () => { ping: () => Promise<unknown> } } }
      ).db = {
        admin: () => ({
          ping: vi.fn().mockRejectedValue(new Error('Connection dropped')),
        }),
      };

      const health = await checkDatabaseHealth();
      expect(health.status).toBe('unhealthy');
      expect(health.error).toContain('Connection dropped');
    });
  });

  describe('Index Synchronization', () => {
    it('should synchronize indexes across registered models', async () => {
      const mockSyncIndexes = vi.fn().mockResolvedValue({});
      (mongoose.models as Record<string, unknown>)['TestModel'] = {
        modelName: 'TestModel',
        syncIndexes: mockSyncIndexes,
      };

      await syncAllIndexes();
      expect(mockSyncIndexes).toHaveBeenCalledTimes(1);

      delete (mongoose.models as Record<string, unknown>)['TestModel'];
    });
  });
});
