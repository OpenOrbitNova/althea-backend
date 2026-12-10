import { describe, it, expect, beforeEach, vi } from 'vitest';
import request from 'supertest';
import mongoose from 'mongoose';
import { createApp } from '../../src/server';
import { User, PasswordCredential } from '../../src/modules/identity/models';
import { AuditLog } from '../../src/modules/audit/models';

describe('ALE-BE-018: User Registration API (POST /api/v1/auth/register)', () => {
  const app = createApp();
  const validUrc = '8e27c19f-b98a-4db5-9e63-95ca5b0a3731';
  const validTimestamp = '1710532800000';

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
  });

  it('should successfully register a new user without automatically authenticating', async () => {
    // Mock User.findOne to return null (no duplicate)
    vi.spyOn(User, 'findOne').mockResolvedValue(null);

    const mockCreatedUser = {
      _id: '672b1234567890abcdef1234',
      email: 'newuser@example.com',
      firstName: 'Faizan',
      lastName: 'Khan',
      displayName: 'Faizan Khan',
      status: 'ACTIVE',
      emailVerified: false,
      createdAt: new Date(),
    };
    vi.spyOn(User, 'create').mockResolvedValue(
      mockCreatedUser as unknown as InstanceType<typeof User>,
    );
    vi.spyOn(PasswordCredential, 'create').mockResolvedValue(
      {} as unknown as InstanceType<typeof PasswordCredential>,
    );
    const auditCreateSpy = vi
      .spyOn(AuditLog, 'create')
      .mockResolvedValue({} as unknown as InstanceType<typeof AuditLog>);

    const response = await request(app)
      .post('/api/v1/auth/register')
      .set('urc', validUrc)
      .set('unique-reference-code', validUrc)
      .set('clientTimestamp', validTimestamp)
      .send({
        email: '  NewUser@Example.COM  ',
        password: 'SecurePassword123!',
        firstName: 'Faizan',
        lastName: 'Khan',
      });

    expect(response.status).toBe(201);
    expect(response.body.status).toBe('success');
    expect(response.body.data.user.email).toBe('newuser@example.com');
    expect(response.body.data.user.firstName).toBe('Faizan');
    expect(response.body.data.user.lastName).toBe('Khan');
    expect(response.body.data.user.emailVerified).toBe(false);
    expect(response.body.data.user.password).toBeUndefined(); // Never return plaintext password
    expect(response.body.data.user.passwordHash).toBeUndefined(); // Never return password hash
    expect(response.body.data.session).toBeUndefined(); // Must NOT automatically authenticate

    // Verify audit log creation
    expect(auditCreateSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: 'USER_REGISTERED',
        urc: validUrc,
      }),
    );
  });

  it('should reject registration if email is already registered (Conflict)', async () => {
    vi.spyOn(User, 'findOne').mockResolvedValue(
      { email: 'existing@example.com' } as unknown as InstanceType<typeof User>,
    );

    const response = await request(app)
      .post('/api/v1/auth/register')
      .set('urc', validUrc)
      .set('unique-reference-code', validUrc)
      .set('clientTimestamp', validTimestamp)
      .send({
        email: 'existing@example.com',
        password: 'ValidPassword123!',
      });

    expect(response.status).toBe(409);
    expect(response.body.error.code).toBe('CONFLICT');
    expect(response.body.error.message).toContain('already exists');
  });

  it('should reject registration with weak password (missing special char or uppercase)', async () => {
    const response = await request(app)
      .post('/api/v1/auth/register')
      .set('urc', validUrc)
      .set('unique-reference-code', validUrc)
      .set('clientTimestamp', validTimestamp)
      .send({
        email: 'test@example.com',
        password: 'alllowercase123',
      });

    expect(response.status).toBe(400);
    expect(response.body.error.code).toBe('VALIDATION_ERROR');
    expect(response.body.error.details).toBeDefined();
  });
});
