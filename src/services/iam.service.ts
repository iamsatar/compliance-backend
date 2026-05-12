import {
  GenerateCredentialReportCommand,
  GenerateCredentialReportCommandOutput,
  GetCredentialReportCommand,
  IAMClient,
} from "@aws-sdk/client-iam";
import { parse } from "csv-parse/sync";

/** How many days of inactivity before a key is considered "unused". */
const UNUSED_KEY_THRESHOLD_DAYS = 90;

export interface IamUserFinding {
  user: string;
  arn: string;
  findings: string[];
}

export interface IamAuditResult {
  status: "ok" | "findings";
  userCount: number;
  usersWithFindings: IamUserFinding[];
}

interface CredentialReportRow {
  user: string;
  arn: string;
  mfa_active: string;
  access_key_1_active: string;
  access_key_1_last_used_date: string;
  access_key_2_active: string;
  access_key_2_last_used_date: string;
  password_enabled: string;
  [key: string]: string;
}

function daysSince(dateStr: string): number | null {
  if (!dateStr || dateStr === "N/A" || dateStr === "no_information")
    return null;
  const then = new Date(dateStr).getTime();
  const now = Date.now();
  return Math.floor((now - then) / (1000 * 60 * 60 * 24));
}

async function waitForCredentialReport(client: IAMClient): Promise<string> {
  // Request generation — may return STARTED or COMPLETE if already fresh.
  let generateResult: GenerateCredentialReportCommandOutput;
  do {
    generateResult = await client.send(new GenerateCredentialReportCommand({}));
    if (generateResult.State !== "COMPLETE") {
      await new Promise((resolve) => setTimeout(resolve, 2000));
    }
  } while (generateResult.State !== "COMPLETE");

  const reportResult = await client.send(new GetCredentialReportCommand({}));

  if (!reportResult.Content) {
    throw new Error("Credential report content is empty.");
  }

  return Buffer.from(reportResult.Content).toString("utf-8");
}

function parseAndAuditReport(csv: string): IamAuditResult {
  const rows: CredentialReportRow[] = parse(csv, {
    columns: true,
    skip_empty_lines: true,
    trim: true,
  });

  const usersWithFindings: IamUserFinding[] = [];

  for (const row of rows) {
    // The root account row has user == '<root_account>'
    if (row.user === "<root_account>") continue;

    const findings: string[] = [];

    // --- MFA check ---
    if (row.mfa_active !== "true") {
      findings.push("MFA is not enabled.");
    }

    // --- Access key 1 ---
    if (row.access_key_1_active === "true") {
      const lastUsedDays = daysSince(row.access_key_1_last_used_date);
      if (lastUsedDays === null) {
        findings.push("Access key 1 is active but has never been used.");
      } else if (lastUsedDays > UNUSED_KEY_THRESHOLD_DAYS) {
        findings.push(
          `Access key 1 is active but has not been used in ${lastUsedDays} days (threshold: ${UNUSED_KEY_THRESHOLD_DAYS}).`,
        );
      }
    }

    // --- Access key 2 ---
    if (row.access_key_2_active === "true") {
      const lastUsedDays = daysSince(row.access_key_2_last_used_date);
      if (lastUsedDays === null) {
        findings.push("Access key 2 is active but has never been used.");
      } else if (lastUsedDays > UNUSED_KEY_THRESHOLD_DAYS) {
        findings.push(
          `Access key 2 is active but has not been used in ${lastUsedDays} days (threshold: ${UNUSED_KEY_THRESHOLD_DAYS}).`,
        );
      }
    }

    if (findings.length > 0) {
      usersWithFindings.push({ user: row.user, arn: row.arn, findings });
    }
  }

  return {
    status: usersWithFindings.length === 0 ? "ok" : "findings",
    userCount: rows.filter((r) => r.user !== "<root_account>").length,
    usersWithFindings,
  };
}

export async function auditIam(): Promise<IamAuditResult> {
  const client = new IAMClient({});
  const csv = await waitForCredentialReport(client);
  return parseAndAuditReport(csv);
}
