"use client";

import { useEffect, useMemo, useState } from "react";
import Image from "next/image";
import infoIcon from "../assets/info.svg";

type VulnerabilityRisk = {
  cveId: string;
  severity: string;
  description: string;
  score: number;
  affectedMachines: string[];
  exposure: number;
  tooltip: any;
};

const BASE_URL = "https://45dd4b13-a54d-424a-ba8f-146262bdb45d.mock.pstmn.io";

const SEVERITY_WEIGHT: Record<string, number> = {
  Critical: 4,
  High: 3,
  Medium: 2,
  Low: 1,
  Unknown: 0.5,
};

function calculateExposure(
  severity: string,
  score: number,
  machineCount: number
) {
  return (
    machineCount *
    (SEVERITY_WEIGHT[severity] ?? SEVERITY_WEIGHT.UNKNOWN) *
    (score || 1)
  );
}

export default function Dashboard() {
  const [data, setData] = useState<VulnerabilityRisk[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [severityFilter, setSeverityFilter] = useState<string>("ALL");
  const [minMachines, setMinMachines] = useState<number>(0);
  const [sortBy, setSortBy] = useState<"severity" | "score" | "exposure">(
    "exposure"
  );

  useEffect(() => {
    async function fetchData() {
      try {
        const [devicesRes, vulnsRes] = await Promise.all([
          fetch(`${BASE_URL}/devices`).then((r) => r.json()),
          fetch(`${BASE_URL}/vulns`).then((r) => r.json()),
        ]);

        const devices = devicesRes.value;
        const vulns = vulnsRes.vulnerabilities;

        const vulnMap = new Map<string, any>();
        vulns.forEach((v: any) => vulnMap.set(v.cve.id, v));

        const resultMap = new Map<string, VulnerabilityRisk>();

        devices.forEach((device: any) => {
          const cveId = device.cveId;
          const vuln = vulnMap.get(cveId);

          if (!resultMap.has(cveId)) {
            const scoreData =
              vuln?.cve?.metrics?.cvssMetricV31?.[0] ??
              vuln?.cve?.metrics?.cvssMetricV2?.[0];

            const score =
              (scoreData?.cvssData?.baseScore || 0) +
              (scoreData?.exploitabilityScore || 0) +
              (scoreData?.impactScore || 0);

            const description =
              vuln?.cve?.descriptions?.find((d: any) => d.lang === "en")
                ?.value ??
              vuln?.cve?.descriptions?.[0]?.value ??
              "No description available";

            const severity = device.severity || "UNKNOWN";

            // Additional tooltip data
            const vector = scoreData?.cvssData?.vectorString ?? "";
            const baseSeverity = scoreData?.baseSeverity ?? "UNKNOWN";
            const weaknesses = vuln?.cve?.weaknesses
              ?.map((w: any) => w.description?.[0]?.value)
              .filter(Boolean);
            const references = vuln?.cve?.references?.map((r: any) => r.url);
            const published = vuln?.cve?.published;
            const lastModified = vuln?.cve?.lastModified;

            resultMap.set(cveId, {
              cveId,
              severity,
              description,
              score,
              affectedMachines: [],
              exposure: 0,
              tooltip: {
                vector,
                baseSeverity,
                weaknesses,
                references,
                published,
                lastModified,
              },
            });
          }

          resultMap.get(cveId)!.affectedMachines.push(device.machineId);
        });

        // Finalize exposure & dedupe machines
        const result = Array.from(resultMap.values()).map((v) => {
          const uniqueMachines = Array.from(new Set(v.affectedMachines));

          return {
            ...v,
            affectedMachines: uniqueMachines,
            exposure: calculateExposure(
              v.severity,
              v.score,
              uniqueMachines.length
            ),
          };
        });

        setData(result);
      } catch {
        setError("Failed to load vulnerability data");
      } finally {
        setLoading(false);
      }
    }

    fetchData();
  }, []);

  const filteredAndSorted = useMemo(() => {
    return data
      .filter((v) =>
        severityFilter === "ALL" ? true : v.severity === severityFilter
      )
      .filter((v) => v.affectedMachines.length >= minMachines)
      .sort((a, b) => {
        console.log("a.severity", a.severity);
        console.log("b.severity", b.severity);
        if (sortBy === "severity") {
          // Sort by severity weight (high → low)
          return (
            (SEVERITY_WEIGHT[b.severity] ?? 0) -
            (SEVERITY_WEIGHT[a.severity] ?? 0)
          );
        }
        return (b[sortBy] as number) - (a[sortBy] as number);
      });
  }, [data, severityFilter, minMachines, sortBy]);

  if (loading) return <p className="p-6">Loading vulnerabilities…</p>;
  if (error) return <p className="p-6 text-red-600">{error}</p>;

  return (
    <main className="p-6 space-y-4">
      <h1 className="text-2xl font-bold">Security Vulnerability Dashboard</h1>

      <div className="flex gap-4 items-center">
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="border p-2"
        >
          <option value="ALL">All Severities</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
        </select>

        <input
          type="number"
          min={0}
          placeholder="Min machines"
          value={minMachines}
          onChange={(e) => setMinMachines(Number(e.target.value))}
          className="border p-2 w-40"
        />

        <select
          value={sortBy}
          onChange={(e) => setSortBy(e.target.value as any)}
          className="border p-2"
        >
          <option value="exposure">Sort by Exposure</option>
          <option value="score">Sort by Score</option>
          <option value="severity">Sort by Severity</option>
        </select>
      </div>

      <table className="w-full border border-collapse">
        <thead>
          <tr className="bg-gray-100">
            <th className="border p-2 text-left">CVE</th>
            <th className="border p-2">Severity</th>
            <th className="border p-2">Exposure</th>
            <th className="border p-2">Machines</th>
          </tr>
        </thead>
        <tbody>
          {filteredAndSorted.map((v) => (
            <tr key={v.cveId}>
              <td className="border p-2">
                <div className="relative inline-block group">
                  <div className="flex gap-2 items-center">
                    <Image
                      src={infoIcon}
                      alt="info"
                      className="w-4 h-4 cursor-pointer"
                    />
                    <div>{v.cveId}</div>
                  </div>

                  <div className="absolute bottom-full transform -translate-x-4 translate-y-2 mb-2 hidden group-hover:block w-64 bg-gray-800 text-white text-xs p-2 rounded shadow-lg z-10 whitespace-pre-line">
                    <div>
                      <strong>Description:</strong> {v.description}
                    </div>
                    {v.tooltip?.baseSeverity && (
                      <div>
                        <strong>Severity:</strong> {v.tooltip.baseSeverity}
                      </div>
                    )}
                    {v.tooltip?.vector && (
                      <div>
                        <strong>CVSS Vector:</strong> {v.tooltip.vector}
                      </div>
                    )}
                    {v.tooltip?.weaknesses && (
                      <div>
                        <strong>Weakness:</strong>{" "}
                        {v.tooltip.weaknesses.join(", ")}
                      </div>
                    )}
                    {v.tooltip?.references && (
                      <div>
                        <strong>References:</strong>
                        <ul className="list-disc ml-4">
                          {v.tooltip.references.map((ref: any, i: number) => (
                            <li key={i}>
                              <a
                                href={ref}
                                target="_blank"
                                className="underline"
                                rel="noopener noreferrer"
                              >
                                {ref}
                              </a>
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {v.tooltip?.published && (
                      <div>
                        <strong>Published:</strong>{" "}
                        {new Date(v.tooltip.published).toLocaleDateString()}
                      </div>
                    )}
                    {v.tooltip?.lastModified && (
                      <div>
                        <strong>Last Modified:</strong>{" "}
                        {new Date(v.tooltip.lastModified).toLocaleDateString()}
                      </div>
                    )}
                  </div>
                </div>
              </td>

              <td className="border p-2">{v.severity}</td>
              <td className="border p-2">{v.exposure.toFixed(0)}</td>
              <td className="border p-2">{v.affectedMachines.length}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </main>
  );
}
