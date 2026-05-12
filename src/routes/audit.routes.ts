import { Request, Response, Router } from "express";
import { auditIam, IamAuditResult } from "../services/iam.service";
import { auditS3, S3AuditResult } from "../services/s3.service";

const router = Router();

interface AuditResponse {
  timestamp: string;
  overallStatus: "ok" | "findings";
  services: {
    iam: IamAuditResult;
    s3: S3AuditResult;
  };
}

/**
 * GET /audit
 * Runs all registered service audits in parallel and returns aggregated results.
 * To add a new service: import its audit function and add it to `Promise.all`.
 */
router.get("/", async (_req: Request, res: Response): Promise<void> => {
  try {
    const [iam, s3] = await Promise.all([auditIam(), auditS3()]);

    const overallStatus: "ok" | "findings" =
      iam.status === "findings" || s3.status === "findings" ? "findings" : "ok";

    const body: AuditResponse = {
      timestamp: new Date().toISOString(),
      overallStatus,
      services: { iam, s3 },
    };

    res.status(200).json(body);
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    res.status(500).json({ error: "Audit failed.", detail: message });
  }
});

export default router;
