import { Request, Response } from 'express';
import crypto from 'crypto';
import { keyManagerService } from '../services/key-manager.service';
import { JWKSResponse } from '../types/signing.types';

export class JwksController {
  /**
   * ALE-BE-044: Serves the public JSON Web Key Set (JWKS).
   * Clients and resource servers fetch this to verify token signatures without
   * having access to Alethia's private keys.
   */
  async getJwks(req: Request, res: Response): Promise<void> {
    const keys = await keyManagerService.getPublishableKeys();
    const responsePayload: JWKSResponse = { keys };

    const bodyString = JSON.stringify(responsePayload);
    const etag = `W/"${crypto.createHash('sha256').update(bodyString).digest('hex').substring(0, 32)}"`;

    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Cache-Control', 'public, max-age=3600, stale-while-revalidate=600');
    res.setHeader('ETag', etag);

    if (req.headers['if-none-match'] === etag) {
      res.status(304).end();
      return;
    }

    res.status(200).send(bodyString);
  }
}

export const jwksController = new JwksController();

