export type RiskLevel = 'Low' | 'Medium' | 'High' | 'Critical';

export type FindingSeverity = 'pass' | 'low' | 'medium' | 'high' | 'critical';

export interface SecurityFinding {
  id: string;
  title: string;
  category: string;
  severity: FindingSeverity;
  points: number;
  detail: string;
}

export interface ParsedUrlParts {
  normalizedUrl: string;
  protocol: string;
  hostname: string;
  subdomainCount: number;
  port: string;
  pathname: string;
  queryParamCount: number;
  hasFragment: boolean;
}

export interface UrlAnalysisResult {
  url: string;
  hostname: string;
  protocol: string;
  riskScore: number;
  riskLevel: RiskLevel;
  summary: string;
  findings: SecurityFinding[];
  recommendations: string[];
  checksPassed: number;
  checksTotal: number;
  parsed: ParsedUrlParts;
}

export interface UrlAnalysisRecord {
  id: string;
  userId: string;
  url: string;
  hostname: string;
  protocol: string;
  riskScore: number;
  riskLevel: RiskLevel;
  summary: string;
  findings: SecurityFinding[];
  recommendations: string[];
  checksPassed: number;
  checksTotal: number;
  createdAt: string;
}

export interface UserProfile {
  id: string;
  email: string;
  fullName: string;
  createdAt: string;
}

export interface AuthSessionResponse {
  token: string;
  user: UserProfile;
  requiresEmailConfirmation?: boolean;
  message?: string;
}

export interface AppConfigResponse {
  authProvider: 'supabase' | 'local';
}

export interface HistoryStats {
  totalScans: number;
  flaggedScans: number;
  cleanScans: number;
  averageRiskScore: number;
}
