export type Level = "high" | "medium" | "low" | "unknown";

export interface Finding {
  id: string;
  area: string;
  level: Level;
  title: string;
  detail: string;
  advice: string;
  bytes: number;
  /** What the script would do, empty if it only reports */
  change: string | null;
}

export interface Report {
  created: string;
  administrator: boolean;
  facts: Array<{ area: string; name: string; value: string }>;
  findings: Finding[];
  /** Written to the log when every change was confirmed */
  changes: string[];
}

export const LEVELS: Record<Level, { label: string; dot: string }> = {
  high: { label: "High", dot: "bg-high" },
  medium: { label: "Medium", dot: "bg-medium" },
  low: { label: "Low", dot: "bg-low" },
  unknown: { label: "Not checked", dot: "bg-line" },
};

const ORDER: Level[] = ["high", "medium", "low", "unknown"];

export const formatSize = (bytes: number) =>
  bytes >= 2 ** 30 ? `${(bytes / 2 ** 30).toFixed(1)} GB` : bytes >= 2 ** 20 ? `${Math.round(bytes / 2 ** 20)} MB` : `${Math.round(bytes / 2 ** 10)} KB`;

export function byArea({ facts, findings }: Report) {
  const names = [...new Set([...facts, ...findings].map(({ area }) => area))];
  return names.map((name) => ({
    name,
    facts: facts.filter(({ area }) => area === name),
    findings: findings.filter(({ area }) => area === name).sort((a, b) => ORDER.indexOf(a.level) - ORDER.indexOf(b.level)),
  }));
}
