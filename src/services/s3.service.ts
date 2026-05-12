import {
  GetBucketEncryptionCommand,
  GetPublicAccessBlockCommand,
  ListBucketsCommand,
  S3Client,
} from "@aws-sdk/client-s3";

export interface S3BucketFinding {
  bucket: string;
  findings: string[];
}

export interface S3AuditResult {
  status: "ok" | "findings";
  bucketCount: number;
  bucketsWithFindings: S3BucketFinding[];
}

async function auditBucket(
  client: S3Client,
  bucketName: string,
): Promise<S3BucketFinding> {
  const findings: string[] = [];

  // --- Public Access Block ---
  try {
    const { PublicAccessBlockConfiguration: pab } = await client.send(
      new GetPublicAccessBlockCommand({ Bucket: bucketName }),
    );

    if (!pab) {
      findings.push("Public Access Block configuration is missing.");
    } else {
      const allBlocked =
        pab.BlockPublicAcls &&
        pab.IgnorePublicAcls &&
        pab.BlockPublicPolicy &&
        pab.RestrictPublicBuckets;

      if (!allBlocked) {
        const disabled: string[] = [];
        if (!pab.BlockPublicAcls) disabled.push("BlockPublicAcls");
        if (!pab.IgnorePublicAcls) disabled.push("IgnorePublicAcls");
        if (!pab.BlockPublicPolicy) disabled.push("BlockPublicPolicy");
        if (!pab.RestrictPublicBuckets) disabled.push("RestrictPublicBuckets");
        findings.push(
          `Public Access Block is not fully enabled. Disabled settings: ${disabled.join(", ")}.`,
        );
      }
    }
  } catch (err: unknown) {
    if (isAwsError(err, "NoSuchPublicAccessBlockConfiguration")) {
      findings.push(
        "Public Access Block is not configured (bucket may be publicly accessible).",
      );
    } else {
      findings.push(
        `Unable to retrieve Public Access Block: ${errorMessage(err)}`,
      );
    }
  }

  // --- Default Encryption ---
  try {
    const { ServerSideEncryptionConfiguration: ssec } = await client.send(
      new GetBucketEncryptionCommand({ Bucket: bucketName }),
    );

    if (!ssec || !ssec.Rules || ssec.Rules.length === 0) {
      findings.push("Default encryption is not enabled.");
    }
  } catch (err: unknown) {
    if (
      isAwsError(err, "ServerSideEncryptionConfigurationNotFoundError") ||
      isAwsError(err, "NoSuchEncryptionConfiguration")
    ) {
      findings.push("Default encryption is not configured.");
    } else {
      findings.push(
        `Unable to retrieve encryption config: ${errorMessage(err)}`,
      );
    }
  }

  return { bucket: bucketName, findings };
}

function isAwsError(err: unknown, code: string): boolean {
  return (
    typeof err === "object" &&
    err !== null &&
    "name" in err &&
    (err as { name: string }).name === code
  );
}

function errorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err);
}

export async function auditS3(): Promise<S3AuditResult> {
  const client = new S3Client({});

  const { Buckets } = await client.send(new ListBucketsCommand({}));

  if (!Buckets || Buckets.length === 0) {
    return { status: "ok", bucketCount: 0, bucketsWithFindings: [] };
  }

  const bucketNames = Buckets.map((b) => b.Name).filter(Boolean) as string[];

  const results = await Promise.all(
    bucketNames.map((name) => auditBucket(client, name)),
  );

  const bucketsWithFindings = results.filter((r) => r.findings.length > 0);

  return {
    status: bucketsWithFindings.length === 0 ? "ok" : "findings",
    bucketCount: bucketNames.length,
    bucketsWithFindings,
  };
}
