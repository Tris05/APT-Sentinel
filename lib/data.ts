export type PhaseId =
  | "reconnaissance"
  | "initial-access"
  | "execution"
  | "persistence"
  | "privilege-escalation"
  | "lateral-movement"
  | "discovery"
  | "exfiltration"
  | "impact-cleanup"

export type AptId = "apt29" | "apt28" | "apt10" | "volt-typhoon" | "oilrig"

export const siteBrand = {
  title: "APT Sentinel – Automated Threat Detection & Response System",
  tagline: "Detect, Analyze, and Respond to Advanced Persistent Threats using ELK + AI.",
}

export const landingCopy = {
  about:
    "APT Sentinel centralizes APT education, ELK KQL/EQL rules, data-source guidance, and practical mitigation/IR checklists to accelerate threat detection.",
  tech: "Core stack: ELK (Elastic, Logstash, Kibana), Sigma, clause-aware RAG, Auto Rule Updates (automated sync).",
  respond: "Streamlined incident response with APT-specific mitigation strategies, containment procedures, and recovery checklists for rapid threat neutralization.",
}

export const aptOverviewIntro = {
  header: "Understanding Advanced Persistent Threats (APTs)",
  whatAreApts: [
    "Highly sophisticated, long-term cyberattacks targeting specific organizations",
    "Use advanced techniques to remain undetected for extended periods",
    "Involve various tactics, techniques, and procedures (TTPs)",
    "Typically state-sponsored or highly resourced actors",
    "Focus on espionage or disruption rather than immediate financial gain",
  ],
  lifecycleTitle: "APT Attack Lifecycle Stages",
  lifecycle: [
    "Reconnaissance - Internal scanning and information gathering",
    "Initial Access - Phishing, exploits, supply-chain compromises",
    "Execution - Running payloads and commands",
    "Persistence - Maintaining access across reboots",
    "Privilege Escalation - Gaining higher-level access",
    "Lateral Movement - Moving through the network",
    "Discovery - System and network enumeration",
    "Exfiltration - Data theft and compression",
    "Impact/Clean-up - Evidence removal and potential destruction",
  ],
  topGroupsTable: [
    {
      group: "APT29 (Cozy Bear)",
      affiliation: "Russian SVR",
      targets: "Governments, think tanks, research institutes",
      characteristics: "Sophisticated espionage, supply-chain attacks, cloud-focused",
    },
    {
      group: "APT28 (Fancy Bear)",
      affiliation: "Russian GRU",
      targets: "Government, military, political organizations",
      characteristics: "Network device exploitation, custom malware, credential theft",
    },
    {
      group: "APT10 (Stone Panda)",
      affiliation: "Chinese MSS",
      targets: "MSPs, healthcare, defense, technology firms",
      characteristics: "MSP compromise, living-off-the-land, large data staging",
    },
    {
      group: "Volt Typhoon",
      affiliation: "PRC-sponsored",
      targets: "US critical infrastructure",
      characteristics: "Living-off-the-land, credential theft, OT focus",
    },
    {
      group: "OilRig (APT34)",
      affiliation: "Iranian government",
      targets: "Middle Eastern energy, telecom, government",
      characteristics: "Spear-phishing, web shells, custom malware",
    },
  ],
}

export const phases: Array<{
  id: PhaseId
  name: string
  description: string
  rules: Array<{ title: string; techniques: string[]; query: string }>
}> = [
  {
    id: "reconnaissance",
    name: "Reconnaissance",
    description: "Internal scanning and information gathering",
    rules: [
      {
        title: "Domain account and group enumeration with net.exe",
        techniques: ["T1087.002", "T1069.002"],
        query: `kql
process where event.code == 1 and process.name in ("net.exe", "net1.exe") 
and process.command_line : ("* user*", "* group*domain*")`,
      },
      {
        title: "Account enumeration with WMIC",
        techniques: ["T1087.001", "T1047"],
        query: `kql
process where event.code == 1 and process.name == "wmic.exe" 
and process.command_line : ("*useraccount*", "*group*")`,
      },
      {
        title: "Active Directory enumeration with PowerShell",
        techniques: ["T1087.002", "T1059.001"],
        query: `kql
any where event.code in (4103, 4104) and event.provider : "*PowerShell*" 
and message : ("Get-ADUser", "Get-ADGroupMember", "Get-ADComputer")`,
      },
    ],
  },
  {
    id: "initial-access",
    name: "Initial Access",
    description: "Phishing, exploits, supply-chain compromises",
    rules: [
      {
        title: "Encoded PowerShell command",
        techniques: ["T1059.001", "T1027"],
        query: `kql
process where event.code == 1 and process.name == "powershell.exe" 
and process.command_line : ("* -enc *", "*FromBase64String*")`,
      },
      {
        title: "Script host launching a remote payload",
        techniques: ["T1218.005", "T1218.010", "T1218.011"],
        query: `kql
process where event.code == 1 and process.name in ("mshta.exe", "wscript.exe", "rundll32.exe", "regsvr32.exe") 
and process.command_line : ("*http*://*", "*.hta*")`,
      },
      {
        title: "Word launching PowerShell",
        techniques: ["T1566.001", "T1059.001"],
        query: `kql
process where event.code == 1 and parent.process.name == "winword.exe" 
and process.name == "powershell.exe"`,
      },
    ],
  },
  {
    id: "execution",
    name: "Execution",
    description: "Running payloads and commands",
    rules: [
      {
        title: "PowerShell download or in-memory execution",
        techniques: ["T1059.001", "T1105"],
        query: `kql
process where event.code == 1 and process.name == "powershell.exe" 
and process.command_line : ("Invoke-WebRequest", "iwr", "wget", "Invoke-Expression")`,
      },
      {
        title: "Command shell with an unusual parent",
        techniques: ["T1059.003"],
        query: `kql
process where event.code == 1 and process.name == "cmd.exe" 
and parent.process.name not in ("explorer.exe", "services.exe")`,
      },
      {
        title: "Rundll32 or Regsvr32 proxy execution",
        techniques: ["T1218.010", "T1218.011"],
        query: `kql
process where event.code == 1 and process.name in ("rundll32.exe", "regsvr32.exe") 
and not process.command_line : "*shell32.dll*,Control_RunDLL*"`,
      },
    ],
  },
  {
    id: "persistence",
    name: "Persistence",
    description: "Maintaining access across reboots",
    rules: [
      {
        title: "Registry Run key modified",
        techniques: ["T1547.001"],
        query: `kql
sysmon where event.code == 13 and TargetObject : 
"*\\Windows\\CurrentVersion\\Run*"
and not Image : "C:\\Windows\\System32\\*"`,
      },
      {
        title: "Scheduled task created",
        techniques: ["T1053.005"],
        query: `kql
security where event.code == 4698 and not winlog.event_data.TaskName : "\\Microsoft\\*"`,
      },
    ],
  },
  {
    id: "privilege-escalation",
    name: "Privilege Escalation",
    description: "Gaining higher-level access",
    rules: [
      {
        title: "Credential dumping tool executed",
        techniques: ["T1003.001"],
        query: `kql
process where event.code == 1 and process.name in ("mimikatz.exe", "procdump.exe", "lsassy.exe")`,
      },
      {
        title: "Service installed from a script or temp folder",
        techniques: ["T1543.003"],
        query: `kql
security where event.code == 7045 and winlog.event_data.ImagePath : 
("*.ps1", "*\\Temp\\*")`,
      },
    ],
  },
  {
    id: "lateral-movement",
    name: "Lateral Movement",
    description: "Moving through the network",
    rules: [
      {
        title: "Interactive RDP logon",
        techniques: ["T1021.001"],
        query: `kql
security where event.code == 4624 and winlog.event_data.LogonType == "10" 
and not user.name : ("SERVICE", "ANONYMOUS LOGON")`,
      },
      {
        title: "Remote execution service started",
        techniques: ["T1569.002", "T1021.002"],
        query: `kql
process where event.code == 1 and process.name in ("psexecsvc.exe", "wmiexec.exe")`,
      },
    ],
  },
  {
    id: "discovery",
    name: "Discovery",
    description: "System and network enumeration",
    rules: [
      {
        title: "Network configuration discovery",
        techniques: ["T1016", "T1049"],
        query: `kql
process where event.code == 1 and process.name in ("ipconfig.exe", "arp.exe", "route.exe", "netstat.exe")`,
      },
      {
        title: "Event log access with wevtutil",
        techniques: ["T1654", "T1070.001"],
        query: `kql
process where event.code == 1 and process.name == "wevtutil.exe" 
and process.command_line : ("qe", "cl", "epl")`,
      },
    ],
  },
  {
    id: "exfiltration",
    name: "Exfiltration",
    description: "Data theft and compression",
    rules: [
      {
        title: "Data archived with a compression tool",
        techniques: ["T1560.001"],
        query: `kql
process where event.code == 1 and process.name in ("7z.exe", "rar.exe", "winrar.exe") 
and process.command_line : ("* a *", "* -p*")`,
      },
      {
        title: "Certutil used to encode or decode files",
        techniques: ["T1140", "T1027"],
        query: `kql
process where event.code == 1 and process.name == "certutil.exe" 
and process.command_line : (" -encode", " -decode")`,
      },
    ],
  },
  {
    id: "impact-cleanup",
    name: "Impact/Clean-up",
    description: "Evidence removal and potential destruction",
    rules: [
      {
        title: "Windows event log cleared",
        techniques: ["T1070.001"],
        query: `kql
process where event.code == 1 and process.name == "wevtutil.exe" 
and process.command_line : " cl " OR security where event.code == 1102`,
      },
      {
        title: "Volume shadow copies deleted",
        techniques: ["T1490"],
        query: `kql
process where event.code == 1 and process.name == "vssadmin.exe" 
and process.command_line : ("delete shadows", "resize shadowstorage")`,
      },
    ],
  },
]

// APT-specific detection rules
export const aptRules: Record<
  AptId,
  {
    name: string
    overview: string[]
    rules: Array<{ title: string; level?: "low" | "medium" | "high" | "critical"; query: string }>
  }
> = {
  apt29: {
    name: "APT29 (Cozy Bear)",
    overview: [
      "PowerShell encoded commands",
      "WMI Event Subscription persistence",
      "Supply chain compromise detection",
      "Large file compression for exfiltration",
    ],
    rules: [
      {
        title: "Reconnaissance - T1595 (Active Scanning)",
        level: "low",
        query: `kql
network where event.type == "connection"
and destination.port in (445, 3389, 5985, 5986)
and source.internal == true and destination.internal == true`,
      },
      {
        title: "Initial Access - T1195.002 (Supply Chain Compromise)",
        level: "critical",
        query: `kql
process where process.parent.name : "SolarWinds.BusinessLayerHost*.exe"
and process.name in ("cmd.exe", "powershell.exe", "rundll32.exe", "cscript.exe", "wscript.exe")`,
      },
      {
        title: "Execution - T1059.001 (PowerShell)",
        query: `kql
process where process.name in ("powershell.exe", "pwsh.exe")
and process.command_line : ("* -enc*", "* -ec *")
and not user.id in ("Administrator", "SYSTEM")`,
      },
      {
        title: "Persistence - T1546.003 (WMI Event Subscription)",
        query: `kql
registry where registry.path : 
"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WMI\\Subscription*"
or process where process.name == "wmiprvse.exe"
and process.command_line : "*eventfilter*"`,
      },
    ],
  },
  apt28: {
    name: "APT28 (Fancy Bear)",
    overview: [
      "Macro-enabled document detection",
      "Registry Run Keys persistence",
      "PsExec lateral movement",
      "Custom malware execution",
    ],
    rules: [
      {
        title: "Initial Access - T1566 (Phishing)",
        level: "critical",
        query: `kql
sequence by user.id with maxspan=15m
[ email where attachment.name : ("*.doc*", "*.xls*") and attachment.macro_enabled == true ]
-> [ process where process.parent.name in ("WINWORD.EXE", "EXCEL.EXE")
and process.name in ("cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe") ]`,
      },
      {
        title: "Lateral Movement - T1021 (Remote Services)",
        query: `kql
process where process.name in ("psexec.exe", "psexec64.exe")
and process.command_line : "*\\\\\\\\*"`,
      },
      {
        title: "Exfiltration - T1041 (Exfil over C2)",
        level: "medium",
        query: `kql
network where network.direction == "outbound"
and destination.internal == false
and bytes_out > 10000000 and bytes_out > bytes_in`,
      },
    ],
  },
  apt10: {
    name: "APT10 (Stone Panda)",
    overview: [
      "ISO/LNK spearphishing detection",
      "DLL hijacking/side-loading",
      "WMIExec lateral movement",
      "MSP credential abuse",
    ],
    rules: [
      {
        title: "Initial Access - T1566 (Spearphishing with LNK/ISO)",
        query: `kql
sequence by user.id with maxspan=20m
[ file where file.extension in ("iso", "img", "lnk") ]
-> [ process where process.parent.name == "explorer.exe"
and process.name in ("rundll32.exe", "regsvr32.exe", "mshta.exe", "powershell.exe", "cmd.exe") ]`,
      },
      {
        title: "Persistence - T1574.001 (DLL Search Order Hijacking)",
        level: "medium",
        query: `kql
file where file.extension == "dll"
and file.path : ("*\\\\ProgramData\\\\*", "*\\\\Users\\\\Public\\\\*", "*\\\\AppData\\\\Local\\\\Temp\\\\*")`,
      },
      {
        title: "Lateral Movement - T1021 (WMIExec)",
        query: `kql
process where (process.name in ("cscript.exe", "wscript.exe")
and process.command_line : "*wmiexec.vbs*")
or (process.parent.name == "wmiprvse.exe" and process.name == "cmd.exe"
and process.command_line : "*\\\\\\\\127.0.0.1\\\\*$*")`,
      },
    ],
  },
  "volt-typhoon": {
    name: "Volt Typhoon",
    overview: [
      "Public-facing application exploits",
      "Living-off-the-land binary usage",
      "OT/ICS network anomalies",
      "Log deletion detection",
    ],
    rules: [
      {
        title: "Reconnaissance - T1595 (Active Scanning)",
        level: "low",
        query: `kql
network where event.type == "connection"
and destination.port in (80, 443, 8080)
and source.internal == true and destination.internal == true
and source.ip != destination.ip`,
      },
      {
        title: "Discovery - T1083 (File & Directory Discovery)",
        level: "medium",
        query: `kql
process where process.name in ("powershell.exe", "pwsh.exe")
and process.command_line : ("*Get-ChildItem*-Recurse*", "*gci *-Recurse*")`,
      },
      {
        title: "Exfiltration - T1041 (Exfil Over C2)",
        query: `kql
network where process.name in ("powershell.exe", "certutil.exe", "bitsadmin.exe", "curl.exe", "rundll32.exe")
and destination.internal == false and bytes_out > bytes_in`,
      },
    ],
  },
  oilrig: {
    name: "OilRig (APT34)",
    overview: [
      "VBS/PowerShell spearphishing",
      "Scheduled task persistence",
      "Web shell deployment",
      "Credential harvesting tools",
    ],
    rules: [
      {
        title: "Initial Access - T1566 (Spearphishing Attachment/Link)",
        query: `kql
sequence by user.id with maxspan=15m
[ email where (attachment.name : "*.lnk" or attachment.name : "*.vbs") ]
-> [ process where process.parent_name == "WINWORD.EXE"
or process.parent_name == "OUTLOOK.EXE" ]`,
      },
      {
        title: "Persistence - T1053.005 (Scheduled Task)",
        query: `kql
registry where registry.path :
"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tasks\\*"
and registry.value_data : ("*powershell*", "*wscript*", "*mshta*", "*AppData*", "*ProgramData*")`,
      },
      {
        title: "Impact/Clean-Up - T1070 (Log Cleanup)",
        query: `kql
process where process.name in ("cmd.exe", "powershell.exe", "wevtutil.exe")
and process.command_line : "*wevtutil* cl *"`,
      },
    ],
  },
}

// Mitigation & Incident Response
export const genericPreventionMeasures = [
  "Enforce strong multifactor authentication (hardware/PKI/U2F preferred)",
  "Patch management interfaces regularly (routers, VPNs, remote access)",
  "Implement network segmentation to limit lateral movement",
  "Deploy EDR/endpoint monitoring with behavioral detection",
  "Apply least privilege for cloud identities and credentials",
  "Enable centralized logging with immutable storage",
  "Conduct regular purple team exercises",
]

export const aptMitigationIR: Record<AptId, { prevention: string[]; incidentResponse: string[] }> = {
  apt29: {
    prevention: [
      "Monitor for unusual MFA prompts and repeated failures (MFA fatigue)",
      "Restrict and monitor third-party/supply-chain software",
      "Implement SBOM and code-signing verification",
      "Deploy EDR tuned to detect obfuscated/packed binaries",
      "Apply least privilege for cloud identities and long-lived credentials",
    ],
    incidentResponse: [
      "Isolate affected systems and preserve evidence (disk images, memory, logs)",
      "Reset and rotate credentials for affected accounts and service principals",
      "Hunt for supply-chain persistence - check for unexpected software updates",
      "Review cloud logs and cross-tenant activity for lateral movement",
      "Report to national CERT/CISA/law enforcement",
    ],
  },
  apt28: {
    prevention: [
      "Patch network equipment and public-facing services quickly",
      "Maintain asset inventory for routers, firewalls and IoT devices",
      "Harden remote management with jump hosts and IP allowlists",
      "Implement network segmentation & egress filtering",
      "Monitor for known exploit usage and firmware modifications",
    ],
    incidentResponse: [
      "Take affected network devices offline into forensics mode",
      "Replace or reflash firmware from trusted sources",
      "Rotate admin credentials and keys for device management",
      "Hunt for backdoors and pivots from network devices into IT/OT networks",
      "Coordinate with vendor/CERT and follow published playbooks",
    ],
  },
  apt10: {
    prevention: [
      "Harden MSP and third-party access with time-bound admin privileges",
      "Monitor supplier and MSP activity via telemetry",
      "Segment customer environments to prevent cross-tenant control",
      "Detect living-off-the-land (LOTL) and off-hour remote access",
      "Use per-customer accounts and separate credentials",
    ],
    incidentResponse: [
      "Revoke MSP/service provider credentials and force re-issuance",
      "Perform immediate credential rotation and MFA reset",
      "Audit MSP session logs (RDP, VPN, privileged sessions)",
      "Perform supply-chain audit for unauthorized software",
      "Notify impacted customers and authorities",
    ],
  },
  "volt-typhoon": {
    prevention: [
      "Implement zero trust and strong identity hygiene",
      "Rotate service accounts and use conditional access",
      "Harden OT/ICS networks with isolation from enterprise networks",
      "Collect and retain logs across IT and OT with immutable storage",
      "Hunt for living-off-the-land behaviors and deleted logs",
    ],
    incidentResponse: [
      "Immediately isolate affected OT systems and switch to manual procedures",
      "Rotate credentials and keys used in OT management and control systems",
      "Search for deliberate log deletion and backdoors",
      "Recover logs from backups and compare to baseline",
      "Engage national-level incident response and industry CERTs",
    ],
  },
  oilrig: {
    prevention: [
      "Enhance email security with DMARC/DKIM/SPF and advanced filtering",
      "Deploy EDR with behavioral detections for custom malware families",
      "Implement network segmentation around critical servers",
      "Remove local admin rights and require strong MFA on remote access",
      "Monitor for web shells and unusual web server activity",
    ],
    incidentResponse: [
      "Quarantine infected endpoints and servers",
      "Hunt for web shells and persistence on web servers and domain controllers",
      "Reset passwords and revoke sessions for affected accounts",
      "Rebuild compromised servers if integrity is uncertain",
      "Share IOCs with sector CERTs/ISACs",
    ],
  },
}

// Data sources (MITRE DS IDs) and requirements
export const dataSources = {
  byCategory: [
    {
      title: "Windows Log Sources (DS0009, DS0019)",
      items: [
        "Sysmon Event IDs: 1 (process creation), 3 (network connections), 11 (file creation), 13 (registry changes)",
        "Windows Security Events: 4688 (process creation), 4624 (logon), 4625 (logon failure), 4698 (scheduled task)",
        "PowerShell Logs: 4103 (module loading), 4104 (script block execution)",
      ],
    },
    {
      title: "Network Data Sources (DS0029)",
      items: ["Firewall logs", "DNS query logs", "Proxy server logs", "Network flow data"],
    },
    {
      title: "Cloud & Identity (DS0026)",
      items: ["Azure AD/Office 365 logs", "AWS CloudTrail", "Authentication logs", "Directory service access"],
    },
    {
      title: "Application Logs (DS0022)",
      items: ["Web server access logs", "Database audit logs", "Email server logs"],
    },
  ],
  aptSpecific: [
    {
      apt: "APT29",
      ds: ["DS0017", "DS0022", "DS0029", "DS0024"],
      keyLogs: "Process commands, Registry, Network traffic, File modifications",
    },
    {
      apt: "APT28",
      ds: ["DS0026", "DS0009", "DS0029", "DS0022"],
      keyLogs: "Authentication logs, Process monitoring, Network traffic, File events",
    },
    {
      apt: "APT10",
      ds: ["DS0017", "DS0009", "DS0029", "DS0024"],
      keyLogs: "Command execution, Process monitoring, Network traffic, Registry logs",
    },
    {
      apt: "Volt Typhoon",
      ds: ["DS0017", "DS0022", "DS0029", "DS0026"],
      keyLogs: "Command logs, File events, Network traffic, Authentication logs",
    },
    {
      apt: "OilRig",
      ds: ["DS0017", "DS0009", "DS0022", "DS0024"],
      keyLogs: "Command execution, Process monitoring, File events, Registry logs",
    },
  ],
}

// Utility for phase/apt resolution
export const phaseSlugToTitle: Record<PhaseId, string> = phases.reduce(
  (acc, p) => {
    acc[p.id] = p.name
    return acc
  },
  {} as Record<PhaseId, string>,
)

export const aptIdToName: Record<AptId, string> = {
  apt29: aptRules.apt29.name,
  apt28: aptRules.apt28.name,
  apt10: aptRules.apt10.name,
  "volt-typhoon": aptRules["volt-typhoon"].name,
  oilrig: aptRules.oilrig.name,
}

export function isAptId(value: unknown): value is AptId {
  return typeof value === "string" && Object.hasOwn(aptRules, value)
}

export function isPhaseId(value: unknown): value is PhaseId {
  return typeof value === "string" && Object.hasOwn(phaseSlugToTitle, value)
}

/** APT rule titles start with the lifecycle phase, as in "Execution - T1059.001 (PowerShell)". */
export function phaseFromRuleTitle(title: string): PhaseId | undefined {
  const name = title.split(" - ")[0].trim().toLowerCase()
  return phases.find((p) => p.name.toLowerCase() === name)?.id
}

const APT_ALIASES: Record<AptId, RegExp> = {
  apt29: /\b(apt ?-?29|cozy ?bear|nobelium|midnight blizzard|the dukes)\b/i,
  apt28: /\b(apt ?-?28|fancy ?bear|forest blizzard|strontium|sofacy)\b/i,
  apt10: /\b(apt ?-?10|stone ?panda|menupass|cicada)\b/i,
  "volt-typhoon": /\b(volt ?typhoon|vanguard ?panda|bronze silhouette)\b/i,
  oilrig: /\b(oil ?rig|apt ?-?34|helix ?kitten|hazel sandstorm)\b/i,
}

/** Finds tracked actors mentioned by any of their public names. */
export function aptFromText(text: string): AptId[] {
  return (Object.keys(APT_ALIASES) as AptId[]).filter((id) => APT_ALIASES[id].test(text))
}
