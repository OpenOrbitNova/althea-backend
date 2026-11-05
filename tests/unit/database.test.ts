import { describe, it, expect, vi, beforeEach } from 'vitest';
import mongoose from 'mongoose';
import {
  connectDatabase,
  disconnectDatabase,
  isDatabaseConnected,
} from '../../src/infrastructure/database';

describe('Database Infrastructure', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('should successfully call mongoose.connect', async () => {
    const mockConnect = vi
      .spyOn(mongoose, 'connect')
      .mockResolvedValue(mongoose as unknown as typeof mongoose);

    const conn = await connectDatabase('mongodb://localhost:27017/test-aletheia');
    expect(mockConnect).toHaveBeenCalledTimes(1);
    expect(conn).toBe(mongoose);
  });

  it('should handle disconnection cleanly', async () => {
    const mockDisconnect = vi.spyOn(mongoose, 'disconnect').mockResolvedValue();

    await disconnectDatabase();
    expect(mockDisconnect).toHaveBeenCalled();
  });

  it('should report database connection status accurately', () => {
    // 0 = disconnected, 1 = connected
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
    expect(isDatabaseConnected()).toBe(true);

    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(0);
    expect(isDatabaseConnected()).toBe(false);
  });
});
