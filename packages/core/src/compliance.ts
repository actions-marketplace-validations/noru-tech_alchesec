export interface ComplianceControlInfo {
  id: string;
  framework: "soc2" | "iso27001";
  title: string;
}

export const SOC2_CONTROLS: Record<string, string> = {
  "CC6.1": "Logical and Physical Access Controls",
  "CC6.2": "Prior to Issuing System Credentials and Granting Access",
  "CC6.3": "Role-Based Access and Least Privilege",
  "CC6.6": "Logical Access Security Measures Against Threats Outside Boundaries",
  "CC6.7": "Restriction of Data Transmission and Movement",
  "CC7.1": "Detection and Monitoring of Configuration Changes and Vulnerabilities",
  "CC7.2": "Monitoring of System Components for Anomalies",
  "CC8.1": "Change Management Process Controls",
  "A1.2": "Environmental Protections, Data Backup, and Recovery",
};

export const ISO27001_CONTROLS: Record<string, string> = {
  "A.5.15": "Access Control",
  "A.8.2": "Privileged Access Rights",
  "A.8.8": "Management of Technical Vulnerabilities",
  "A.8.9": "Configuration Management",
  "A.8.10": "Information Deletion",
  "A.8.11": "Data Masking",
  "A.8.13": "Information Backup",
  "A.8.15": "Logging",
  "A.8.20": "Networks Security",
  "A.8.24": "Use of Cryptography",
  "A.8.26": "Application Security Requirements",
  "A.8.32": "Change Management",
};

export interface ComplianceSummary {
  framework: "soc2" | "iso27001";
  controlsEvaluated: number;
  controlsPassed: string[];
  controlsFailed: Array<{
    controlId: string;
    title: string;
    findingCount: number;
    ruleIds: string[];
  }>;
  scorePercent: number;
}
