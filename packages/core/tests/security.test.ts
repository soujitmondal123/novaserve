import { describe, it, expect } from "vitest";
import { NovaSecurityScanner } from "../src/security/scanner.js";
import type { NovaIRGraph, NovaIRPermission } from "../src/ir/schema.js";

function permission(overrides: Partial<NovaIRPermission> = {}): NovaIRPermission {
  return {
    id: "perm-worker-bucket",
    targetFunction: "worker",
    actions: ["s3:GetObject"],
    resources: ["arn:aws:s3:::uploads/*"],
    reason: "Graph binding access",
    ...overrides,
  };
}

function scan(...permissions: NovaIRPermission[]) {
  const ir: NovaIRGraph = {
    schemaVersion: "1.0.0",
    app: { name: "test-app", version: "1.0.0", environment: "test", hash: "" },
    resources: {},
    dependencies: [],
    capabilitiesRequired: [],
    permissions,
    outputs: {},
    buildMetadata: { createdIso: "", novaVersion: "" },
  };
  return NovaSecurityScanner.scan(ir);
}

describe("IAM wildcard diagnostics", () => {
  it("reports a global action wildcard as critical with the permission and function", () => {
    const report = scan(permission({ actions: ["*"] }));
    expect(report.criticalCount).toBe(1);
    expect(report.findings[0]).toMatchObject({
      id: "SEC-IAM-001-perm-worker-bucket",
      severity: "CRITICAL",
      resourceId: "worker",
    });
    expect(report.findings[0].description).toContain("perm-worker-bucket");
    expect(report.findings[0].description).toContain('"*"');
    expect(report.findings[0].remediation).toContain("explicit IAM actions");
  });

  it("reports service and partial action patterns, including question marks", () => {
    const report = scan(permission({
      actions: ["s3:*", "dynamodb:Get*", "iam:ListRole?", "s3:GetObject"],
    }));
    expect(report.totalFindings).toBe(1);
    expect(report.highCount).toBe(1);
    const finding = report.findings[0];
    expect(finding.id).toBe("SEC-IAM-001-perm-worker-bucket");
    for (const action of ["s3:*", "dynamodb:Get*", "iam:ListRole?"]) {
      expect(finding.description).toContain(JSON.stringify(action));
    }
    expect(finding.description).not.toContain("s3:GetObject");
  });

  it("reports mixed wildcard actions once at the highest severity", () => {
    const report = scan(permission({ actions: ["s3:*", "*", "s3:*"] }));
    expect(report.totalFindings).toBe(1);
    expect(report.criticalCount).toBe(1);
    expect(report.findings[0].description.match(/"s3:\*"/g)).toHaveLength(1);
  });

  it("does not flag explicit actions with generated, scoped ARN patterns", () => {
    const report = scan(permission(), permission({
      id: "perm-worker-database",
      actions: ["dynamodb:GetItem"],
      resources: ["arn:aws:dynamodb:*:*:table/orders"],
    }), permission({
      id: "perm-worker-secret",
      actions: ["secretsmanager:GetSecretValue"],
      resources: ["arn:aws:secretsmanager:*:*:secret:api-key-*"],
    }));
    expect(report.totalFindings).toBe(0);
  });

  it("reports the unscoped resource rule even for mixed-case action names", () => {
    const report = scan(permission({
      actions: ["S3:GetObject", "DynamoDB:Query", "logs:CreateLogGroup"],
      resources: ["arn:aws:s3:::uploads/*", "*"],
    }));
    expect(report.highCount).toBe(1);
    const finding = report.findings[0];
    expect(finding.id).toBe("SEC-IAM-002-perm-worker-bucket");
    expect(finding.description).toContain("perm-worker-bucket");
    expect(finding.description).toContain('"*"');
    expect(finding.description).toContain("S3:GetObject");
    expect(finding.description).toContain("DynamoDB:Query");
    expect(finding.description).not.toContain("logs:CreateLogGroup");
  });

  it("retains both findings when an action and resource are unscoped", () => {
    const report = scan(permission({ actions: ["s3:*"], resources: ["*"] }));
    expect(report.findings.map((finding) => finding.id)).toEqual([
      "SEC-IAM-001-perm-worker-bucket",
      "SEC-IAM-002-perm-worker-bucket",
    ]);
    expect(report.highCount).toBe(2);
  });

  it("preserves distinct permission IDs and severity ordering", () => {
    const report = scan(
      permission({ actions: ["s3:*"] }),
      permission({ id: "perm-other", targetFunction: "other", actions: ["*"] }),
    );
    expect(report.findings.map(({ id, resourceId }) => ({ id, resourceId }))).toEqual([
      { id: "SEC-IAM-001-perm-other", resourceId: "other" },
      { id: "SEC-IAM-001-perm-worker-bucket", resourceId: "worker" },
    ]);
    expect(report.criticalCount).toBe(1);
    expect(report.highCount).toBe(1);
  });
});
