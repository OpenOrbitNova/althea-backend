import { describe, it, expect } from 'vitest';
import request from 'supertest';
import { createApp } from '../../src/server';

describe('GET /health', () => {
  const app = createApp();
  const validUrc = 'd83c27e8-466d-4dc5-8f67-82be99fa9b8b';
  const validTimestamp = '1710532800000';

  it('should return 200 and { status: "ok" } when compulsory headers are supplied', async () => {
    const response = await request(app)
      .get('/health')
      .set('urc', validUrc)
      .set('unique-reference-code', validUrc)
      .set('clientTimestamp', validTimestamp);

    expect(response.status).toBe(200);
    expect(response.body).toEqual({ status: 'ok' });
    expect(response.headers['urc']).toBe(validUrc);
    expect(response.headers['unique-reference-code']).toBe(validUrc);
  });

  it('should return 200 and { status: "ok" } without compulsory headers for container healthchecks', async () => {
    const response = await request(app).get('/health');

    expect(response.status).toBe(200);
    expect(response.body).toEqual({ status: 'ok' });
  });

  it('should return 400 when compulsory headers are missing on protected routes', async () => {
    const response = await request(app).get('/api/docs/openapi.json');

    expect(response.status).toBe(400);
    expect(response.body.error.code).toBe('INVALID_REQUEST');
    expect(response.body.error.message).toBe('Compulsory headers validation failed');
    expect(response.body.error.details).toBeDefined();
    expect(response.body.error.requestId).toBeDefined();
  });

  it('should return 400 when unique-reference-code does not match urc', async () => {
    const response = await request(app)
      .get('/api/docs/openapi.json')
      .set('urc', validUrc)
      .set('unique-reference-code', 'a725eb7a-36b1-4c19-913a-a53dbeee1970')
      .set('clientTimestamp', validTimestamp);

    expect(response.status).toBe(400);
    expect(response.body.error.code).toBe('INVALID_REQUEST');
    expect(response.body.error.details).toContain(
      "Header 'unique-reference-code' must match header 'urc'",
    );
  });

  it('should return detailed health status including database state when requested', async () => {
    const response = await request(app)
      .get('/health?detailed=true')
      .set('urc', validUrc)
      .set('unique-reference-code', validUrc)
      .set('clientTimestamp', validTimestamp);

    expect([200, 503]).toContain(response.status);
    expect(response.body.database).toBeDefined();
    expect(response.body.database.readyState).toBeDefined();
  });

  it('should successfully respond to browser CORS preflight OPTIONS requests without correlation headers', async () => {
    const response = await request(app)
      .options('/api/v1/auth/register')
      .set('Origin', 'http://localhost:3000')
      .set('Access-Control-Request-Method', 'POST')
      .set(
        'Access-Control-Request-Headers',
        'Content-Type, urc, unique-reference-code, clientTimestamp',
      );

    expect(response.status).toBe(204);
    expect(response.headers['access-control-allow-origin']).toBe('http://localhost:3000');
    expect(response.headers['access-control-allow-credentials']).toBe('true');
  });
});
