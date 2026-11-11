import type { VulnerabilityRecord } from '../../../../helpers/cveService';
import type {
  AnalysisConfidence,
  AnalysisEvidence,
  AnalysisPhase,
  AnalysisState,
  AnalyzedTarget,
  OpenPort,
  SearchSploitResult,
  Technology,
} from "../../../types";

import { scoreExposure, type ScoreExposureData } from "./calculateExposure";
import { scoreImpact, type ScoreImpactData } from "./calculateImpact";
import { scoreLifeOfServer, type ScoreLifeOfServerData } from "./calculateLifeOsServer";
import { scoreWeakness, type ScoreWeaknessData } from "./calculateWeakness";

export function buildRiskContext(item: AnalyzedTarget): {
  impact: ScoreImpactData;
  exposure: ScoreExposureData;
  availability: ScoreLifeOfServerData;
  weakness: ScoreWeaknessData;
  host: string;
  url: string;
  title: string | null;
  infraType: number;
  httpStack: Technology[] | [];
  evidence: AnalysisEvidence | undefined;
  analysisPhase: AnalysisPhase | undefined;
  analysisState: AnalysisState | undefined;
  analysisConfidence: AnalysisConfidence | undefined;
  openPorts: OpenPort[] | [];
  vulnerabilities: VulnerabilityRecord[] | [];
} {
  return {
    impact: scoreImpact(item),
    exposure: scoreExposure(item),
    availability: scoreLifeOfServer(item),
    weakness: scoreWeakness(item),

    // Identidad y contexto del activo.
    host: item.host,
    url: item.url,
    title: item.title,
    infraType: item.infra_type,

    // Tecnologías y evidencia.
    httpStack: item.http_stack ?? [],
    evidence: item.evidence,
    analysisState: item.analysis_state,
    analysisPhase: item.analysis_phase,
    analysisConfidence: item.analysis_confidence,

    // Servicios y datos adicionales.
    openPorts: item.open_ports ?? [],
    vulnerabilities: item.vulnerabilities ?? [],
  };
}
