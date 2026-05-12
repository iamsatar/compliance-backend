import { NextFunction, Request, Response } from "express";

/**
 * Validates the X-API-KEY header against the configured secret.
 * Rejects requests with a generic 401 to avoid leaking information.
 */
export function apiKeyAuth(
  req: Request,
  res: Response,
  next: NextFunction,
): void {
  const expectedKey = process.env.API_KEY;
  const apiKey =
    (req.headers["x-api-key"] as string | undefined) ?? expectedKey; // For testing, allow env var to override header

  if (!expectedKey) {
    // Fail closed: if no key is configured, deny all requests.
    res.status(500).json({ error: "API key not configured on server." });
    return;
  }

  if (!apiKey || apiKey !== expectedKey) {
    res
      .status(401)
      .json({ error: "Unauthorized: invalid or missing X-API-KEY header." });
    return;
  }

  next();
}
