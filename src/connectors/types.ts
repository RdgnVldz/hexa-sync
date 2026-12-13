export type Severity = "critical" | "high" | "medium" | "low" | "unknown";

export interface AffectedPackage {
  ecosystem: string;
  name: string;
  vulnerableRange: string | null;
  patchedVersion: string | null;
}

/** The shape every connector produces, no matter which source it reads from. */
export interface Advisory {
  source: string;
  externalId: string;
  cveId: string | null;
  title: string;
  description: string | null;
  severity: Severity;
  cvssScore: number | null;
  url: string;
  publishedAt: string;
  updatedAt: string;
  withdrawnAt: string | null;
  packages: AffectedPackage[];
}