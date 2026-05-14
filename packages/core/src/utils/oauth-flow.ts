/**
 * @license
 * Copyright 2025 Google LLC
 * SPDX-License-Identifier: Apache-2.0
 */

import * as http from 'node:http';
import * as crypto from 'node:crypto';
import type * as net from 'node:net';
import process from 'node:process';
import { debugLogger } from './debugLogger.js';

export const REDIRECT_PATH = '/oauth/callback';
const HTTP_OK = 200;

export interface OAuthAuthorizationResponse {
  code: string;
  state: string;
}

export interface OAuthTokenResponse {
  access_token: string;
  token_type: string;
  refresh_token?: string;
  expires_in?: number;
  scope?: string;
}

/**
 * Generate PKCE parameters for OAuth flow.
 * @returns Object containing codeVerifier, codeChallenge, and state
 */
export function generatePKCEParams(): {
  codeVerifier: string;
  codeChallenge: string;
  state: string;
} {
  const codeVerifier = crypto.randomBytes(64).toString('base64url');
  const codeChallenge = crypto
    .createHash('sha256')
    .update(codeVerifier)
    .digest('base64url');
  const state = crypto.randomBytes(16).toString('base64url');

  return { codeVerifier, codeChallenge, state };
}

/**
 * Start a local HTTP server to handle OAuth callback.
 * The server will listen on the specified port (or port 0 for OS assignment).
 *
 * @param expectedState The state parameter to validate
 * @param port Optional preferred port to listen on
 * @returns Object containing the port (available immediately) and a promise for the auth response
 */
export function startCallbackServer(
  expectedState: string,
  port?: number,
): {
  port: Promise<number>;
  response: Promise<OAuthAuthorizationResponse>;
  close: () => void;
  server: http.Server;
} {
  let portResolve: (port: number) => void;
  let portReject: (error: Error) => void;
  const portPromise = new Promise<number>((resolve, reject) => {
    portResolve = resolve;
    portReject = reject;
  });

  let timeoutId: NodeJS.Timeout | undefined;
  let serverPort: number;

  let resolveResponse: (value: OAuthAuthorizationResponse) => void;
  let rejectResponse: (reason: unknown) => void;
  const responsePromise = new Promise<OAuthAuthorizationResponse>(
    (resolve, reject) => {
      resolveResponse = resolve;
      rejectResponse = reject;
    },
  );

  const server = http.createServer(
    async (req: http.IncomingMessage, res: http.ServerResponse) => {
      try {
        const url = new URL(req.url ?? '', 'http://localhost');

        if (url.pathname !== REDIRECT_PATH) {
          res.writeHead(404);
          res.end('Not found');
          return;
        }

        const code = url.searchParams.get('code');
        const state = url.searchParams.get('state');
        const error = url.searchParams.get('error');

        if (error) {
          res.writeHead(HTTP_OK, { 'Content-Type': 'text/html' });
          res.end(`
          <html>
            <body>
              <h1>Authentication Failed</h1>
              <p>Error: ${error.replace(/</g, '&lt;').replace(/>/g, '&gt;')}</p>
              <p>${(url.searchParams.get('error_description') || '').replace(/</g, '&lt;').replace(/>/g, '&gt;')}</p>
              <p>You can close this window.</p>
            </body>
          </html>
        `);
          server.close();
          rejectResponse(new Error(`OAuth error: ${error}`));
          return;
        }

        if (!code || !state) {
          res.writeHead(400);
          res.end('Missing code or state parameter');
          return;
        }

        if (state !== expectedState) {
          res.writeHead(400);
          res.end('Invalid state parameter');
          server.close();
          rejectResponse(new Error('State mismatch - possible CSRF attack'));
          return;
        }

        // Send success response to browser
        res.writeHead(HTTP_OK, { 'Content-Type': 'text/html' });
        res.end(`
        <html>
          <body>
            <h1>Authentication Successful!</h1>
            <p>You can close this window and return to Gemini CLI.</p>
            <script>window.close();</script>
          </body>
        </html>
      `);

        server.close();
        resolveResponse({ code, state });
      } catch (error) {
        server.close();
        rejectResponse(error);
      }
    },
  );

  server.on('error', (error) => {
    portReject(error);
    rejectResponse(error);
  });

  // Determine which port to use (env var, argument, or OS-assigned)
  let listenPort: number | undefined = 0; // Default to OS-assigned port

  const portStr = process.env['OAUTH_CALLBACK_PORT'];
  if (portStr) {
    const envPort = parseInt(portStr, 10);
    if (isNaN(envPort) || envPort <= 0 || envPort > 65535) {
      const error = new Error(
        `Invalid value for OAUTH_CALLBACK_PORT: "${portStr}"`,
      );
      portReject(error);
      rejectResponse(error);
      listenPort = undefined;
    } else {
      listenPort = envPort;
    }
  } else if (port !== undefined) {
    listenPort = port;
  }

  if (listenPort !== undefined) {
    server.listen(listenPort, () => {
      // eslint-disable-next-line @typescript-eslint/no-unsafe-type-assertion
      const address = server.address() as net.AddressInfo;
      serverPort = address.port;
      debugLogger.log(`OAuth callback server listening on port ${serverPort}`);
      portResolve(serverPort); // Resolve port promise immediately
    });
  }

  const abortController = new AbortController();
  timeoutId = setTimeout(
    () => {
      abortController.abort(new Error('OAuth callback timeout'));
    },
    5 * 60 * 1000,
  );
  timeoutId.unref();

  const onAbort = () => {
    server.close();
    rejectResponse(abortController.signal.reason);
  };
  abortController.signal.addEventListener('abort', onAbort, { once: true });

  server.on('close', () => {
    abortController.signal.removeEventListener('abort', onAbort);
  });

  // Attach a no-op catch to prevent unhandled rejections if the promise is abandoned.
  // The caller can still await it and catch their own errors.
  responsePromise.catch(() => {});

  return {
    port: portPromise,
    response: responsePromise,
    close: () => {
      if (timeoutId) {
        clearTimeout(timeoutId);
        timeoutId = undefined;
      }
      server.close();
    },
    server,
  };
}

/**
 * Extract the port number from a URL string if available and valid.
 *
 * @param urlString The URL string to parse
 * @returns The port number or undefined if not found or invalid
 */
export function getPortFromUrl(urlString: string | undefined): number | undefined {
  if (!urlString) return undefined;
  try {
    const url = new URL(urlString);
    if (url.port) {
      const parsedPort = parseInt(url.port, 10);
      if (!isNaN(parsedPort) && parsedPort > 0 && parsedPort <= 65535) {
        return parsedPort;
      }
    }
  } catch {
    // Ignore invalid URLs
  }
  return undefined;
}

export interface OAuthFlowConfig {
  clientId: string;
  clientSecret?: string;
  authorizationUrl?: string;
  tokenUrl?: string;
  scopes?: string[];
  audiences?: string[];
  redirectUri?: string;
}

/**
 * Build the authorization URL for the OAuth flow.
 */
export function buildAuthorizationUrl(
  config: OAuthFlowConfig,
  pkceParams: { codeChallenge: string; state: string },
  redirectPort: number,
  resource?: string,
): string {
  const redirectUri =
    config.redirectUri || `http://localhost:${redirectPort}${REDIRECT_PATH}`;

  const params = new URLSearchParams({
    client_id: config.clientId,
    response_type: 'code',
    redirect_uri: redirectUri,
    code_challenge: pkceParams.codeChallenge,
    code_challenge_method: 'S256',
    state: pkceParams.state,
  });

  if (config.scopes && config.scopes.length > 0) {
    params.append('scope', config.scopes.join(' '));
  }

  if (config.audiences && config.audiences.length > 0) {
    params.append('audience', config.audiences.join(' '));
  }

  if (resource) {
    params.append('resource', resource);
  }

  const url = new URL(config.authorizationUrl || '');
  params.forEach((value, key) => {
    url.searchParams.append(key, value);
  });

  return url.toString();
}

/**
 * Exchange the authorization code for tokens.
 */
export async function exchangeCodeForToken(
  config: OAuthFlowConfig,
  code: string,
  codeVerifier: string,
  redirectPort: number,
  resource?: string,
): Promise<OAuthTokenResponse> {
  const redirectUri =
    config.redirectUri || `http://localhost:${redirectPort}${REDIRECT_PATH}`;

  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: redirectUri,
    code_verifier: codeVerifier,
    client_id: config.clientId,
  });

  if (config.clientSecret) {
    body.append('client_secret', config.clientSecret);
  }

  if (resource) {
    body.append('resource', resource);
  }

  const response = await fetch(config.tokenUrl || '', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json, application/x-www-form-urlencoded',
    },
    body: body.toString(),
  });

  if (!response.ok) {
    const text = await response.text();
    let errorDetail = text;
    let isStandardError = false;
    try {
      const errorJson = JSON.parse(text) as Record<string, unknown>;
      const error = (errorJson['error'] as string) || '';
      const description = (errorJson['error_description'] as string) || '';
      if (error || description) {
        errorDetail = error && description ? `${error} - ${description}` : (error || description);
        isStandardError = true;
      }
    } catch {
      try {
        const params = new URLSearchParams(text);
        const error = params.get('error') || '';
        const description = params.get('error_description') || '';
        if (error || description) {
          errorDetail = error && description ? `${error} - ${description}` : (error || description);
          isStandardError = true;
        }
      } catch {
        // Fallback to raw text
      }
    }
    const message = isStandardError ? errorDetail : `${response.status} - ${errorDetail}`;
    throw new Error(`Token exchange failed: ${message}`);
  }

  const contentType = response.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    const text = await response.text();
    // eslint-disable-next-line @typescript-eslint/no-unsafe-type-assertion
    const result = JSON.parse(text) as OAuthTokenResponse;
    if (!result.access_token) {
      throw new Error(`Token exchange failed: Missing access_token in response`);
    }
    if (!result.token_type) {
      result.token_type = 'Bearer';
    }
    return result;
  } else {
    const text = await response.text();
    const params = new URLSearchParams(text);
    const result: Record<string, string | number> = {};
    params.forEach((value, key) => {
      if (key === 'expires_in' || key === 'expires') {
        const parsed = parseInt(value, 10);
        if (!isNaN(parsed)) {
          result[key] = parsed;
          return;
        }
      }
      result[key] = value;
    });
    if (!result['access_token']) {
      throw new Error(`Token exchange failed: Missing access_token in response`);
    }
    if (!result['token_type']) {
      result['token_type'] = 'Bearer';
    }
    return result as unknown as OAuthTokenResponse;
  }
}

/**
 * Refresh an expired access token using a refresh token.
 */
export async function refreshAccessToken(
  config: { clientId: string; clientSecret?: string; scopes?: string[]; audiences?: string[] },
  refreshToken: string,
  tokenUrl: string,
  resource?: string,
): Promise<OAuthTokenResponse> {
  const body = new URLSearchParams({
    grant_type: 'refresh_token',
    refresh_token: refreshToken,
    client_id: config.clientId,
  });

  if (config.clientSecret) {
    body.append('client_secret', config.clientSecret);
  }

  if (config.scopes && config.scopes.length > 0) {
    body.append('scope', config.scopes.join(' '));
  }

  if (config.audiences && config.audiences.length > 0) {
    body.append('audience', config.audiences.join(' '));
  }

  if (resource) {
    body.append('resource', resource);
  }

  const response = await fetch(tokenUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json, application/x-www-form-urlencoded',
    },
    body: body.toString(),
  });

  if (!response.ok) {
    const text = await response.text();
    let errorDetail = text;
    let isStandardError = false;
    try {
      const errorJson = JSON.parse(text) as Record<string, unknown>;
      const error = (errorJson['error'] as string) || '';
      const description = (errorJson['error_description'] as string) || '';
      if (error || description) {
        errorDetail = error && description ? `${error} - ${description}` : (error || description);
        isStandardError = true;
      }
    } catch {
      try {
        const params = new URLSearchParams(text);
        const error = params.get('error') || '';
        const description = params.get('error_description') || '';
        if (error || description) {
          errorDetail = error && description ? `${error} - ${description}` : (error || description);
          isStandardError = true;
        }
      } catch {
        // Fallback to raw text
      }
    }
    const message = isStandardError ? errorDetail : `${response.status} - ${errorDetail}`;
    throw new Error(`Token refresh failed: ${message}`);
  }

  const contentType = response.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    const text = await response.text();
    // eslint-disable-next-line @typescript-eslint/no-unsafe-type-assertion
    const result = JSON.parse(text) as OAuthTokenResponse;
    if (!result.token_type) {
      result.token_type = 'Bearer';
    }
    return result;
  } else {
    const text = await response.text();
    const params = new URLSearchParams(text);
    const result: Record<string, string | number> = {};
    params.forEach((value, key) => {
      if (key === 'expires_in' || key === 'expires') {
        const parsed = parseInt(value, 10);
        if (!isNaN(parsed)) {
          result[key] = parsed;
          return;
        }
      }
      result[key] = value;
    });
    if (!result['token_type']) {
      result['token_type'] = 'Bearer';
    }
    return result as unknown as OAuthTokenResponse;
  }
}
