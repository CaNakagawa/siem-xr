// MITRE ATT&CK Enterprise technique names for the ids alerts carry most often, shipped with the
// app (no download). An id not listed shows its parent technique's name, or the id alone.

const NAMES = {
  T1003: 'OS Credential Dumping', 'T1003.001': 'LSASS Memory', 'T1003.002': 'Security Account Manager', 'T1003.003': 'NTDS', 'T1003.006': 'DCSync',
  T1005: 'Data from Local System', T1007: 'System Service Discovery', T1012: 'Query Registry',
  T1016: 'System Network Configuration Discovery', T1018: 'Remote System Discovery',
  T1021: 'Remote Services', 'T1021.001': 'Remote Desktop Protocol', 'T1021.002': 'SMB/Windows Admin Shares', 'T1021.004': 'SSH', 'T1021.006': 'Windows Remote Management',
  T1027: 'Obfuscated Files or Information', T1033: 'System Owner/User Discovery',
  T1036: 'Masquerading', 'T1036.005': 'Match Legitimate Name or Location',
  T1040: 'Network Sniffing', T1041: 'Exfiltration Over C2 Channel', T1046: 'Network Service Discovery',
  T1047: 'Windows Management Instrumentation', T1048: 'Exfiltration Over Alternative Protocol', T1049: 'System Network Connections Discovery',
  T1053: 'Scheduled Task/Job', 'T1053.003': 'Cron', 'T1053.005': 'Scheduled Task',
  T1055: 'Process Injection', T1057: 'Process Discovery',
  T1059: 'Command and Scripting Interpreter', 'T1059.001': 'PowerShell', 'T1059.003': 'Windows Command Shell', 'T1059.004': 'Unix Shell',
  'T1059.005': 'Visual Basic', 'T1059.006': 'Python', 'T1059.007': 'JavaScript',
  T1068: 'Exploitation for Privilege Escalation', T1069: 'Permission Groups Discovery',
  T1070: 'Indicator Removal', 'T1070.001': 'Clear Windows Event Logs', 'T1070.004': 'File Deletion',
  T1071: 'Application Layer Protocol', 'T1071.001': 'Web Protocols', 'T1071.004': 'DNS',
  T1078: 'Valid Accounts', 'T1078.002': 'Domain Accounts', 'T1078.003': 'Local Accounts',
  T1082: 'System Information Discovery', T1083: 'File and Directory Discovery', T1087: 'Account Discovery',
  T1090: 'Proxy', T1095: 'Non-Application Layer Protocol', T1098: 'Account Manipulation',
  T1102: 'Web Service', T1105: 'Ingress Tool Transfer', T1106: 'Native API',
  T1110: 'Brute Force', 'T1110.001': 'Password Guessing', 'T1110.003': 'Password Spraying', 'T1110.004': 'Credential Stuffing',
  T1112: 'Modify Registry', T1113: 'Screen Capture', T1114: 'Email Collection', T1119: 'Automated Collection',
  T1120: 'Peripheral Device Discovery', T1124: 'System Time Discovery', T1132: 'Data Encoding', T1133: 'External Remote Services',
  T1134: 'Access Token Manipulation', T1135: 'Network Share Discovery', T1136: 'Create Account', T1137: 'Office Application Startup',
  T1140: 'Deobfuscate/Decode Files or Information', T1176: 'Browser Extensions', T1185: 'Browser Session Hijacking',
  T1190: 'Exploit Public-Facing Application', T1197: 'BITS Jobs', T1199: 'Trusted Relationship', T1201: 'Password Policy Discovery',
  T1203: 'Exploitation for Client Execution', T1204: 'User Execution', 'T1204.001': 'Malicious Link', 'T1204.002': 'Malicious File',
  T1207: 'Rogue Domain Controller', T1210: 'Exploitation of Remote Services', T1212: 'Exploitation for Credential Access',
  T1217: 'Browser Information Discovery',
  T1218: 'System Binary Proxy Execution', 'T1218.005': 'Mshta', 'T1218.010': 'Regsvr32', 'T1218.011': 'Rundll32',
  T1219: 'Remote Access Software', T1222: 'File and Directory Permissions Modification',
  T1480: 'Execution Guardrails', T1482: 'Domain Trust Discovery', T1484: 'Domain or Tenant Policy Modification',
  T1485: 'Data Destruction', T1486: 'Data Encrypted for Impact', T1489: 'Service Stop', T1490: 'Inhibit System Recovery',
  T1491: 'Defacement', T1496: 'Resource Hijacking', T1497: 'Virtualization/Sandbox Evasion', T1498: 'Network Denial of Service',
  T1505: 'Server Software Component', 'T1505.003': 'Web Shell', T1518: 'Software Discovery',
  T1529: 'System Shutdown/Reboot', T1531: 'Account Access Removal', T1539: 'Steal Web Session Cookie',
  T1543: 'Create or Modify System Process', 'T1543.003': 'Windows Service',
  T1546: 'Event Triggered Execution', T1547: 'Boot or Logon Autostart Execution', 'T1547.001': 'Registry Run Keys / Startup Folder',
  T1548: 'Abuse Elevation Control Mechanism', 'T1548.002': 'Bypass User Account Control',
  T1550: 'Use Alternate Authentication Material', 'T1550.002': 'Pass the Hash', 'T1550.003': 'Pass the Ticket',
  T1552: 'Unsecured Credentials', T1553: 'Subvert Trust Controls', T1555: 'Credentials from Password Stores',
  T1556: 'Modify Authentication Process', T1557: 'Adversary-in-the-Middle',
  T1558: 'Steal or Forge Kerberos Tickets', 'T1558.003': 'Kerberoasting',
  T1559: 'Inter-Process Communication', T1560: 'Archive Collected Data',
  T1562: 'Impair Defenses', 'T1562.001': 'Disable or Modify Tools',
  T1563: 'Remote Service Session Hijacking', T1564: 'Hide Artifacts',
  T1566: 'Phishing', 'T1566.001': 'Spearphishing Attachment', 'T1566.002': 'Spearphishing Link',
  T1567: 'Exfiltration Over Web Service', T1568: 'Dynamic Resolution',
  T1569: 'System Services', 'T1569.002': 'Service Execution',
  T1570: 'Lateral Tool Transfer', T1571: 'Non-Standard Port', T1572: 'Protocol Tunneling', T1573: 'Encrypted Channel',
  T1574: 'Hijack Execution Flow', 'T1574.002': 'DLL Side-Loading',
  T1588: 'Obtain Capabilities', T1595: 'Active Scanning', T1620: 'Reflective Code Loading', T1621: 'Multi-Factor Authentication Request Generation',
};

/** The name of a technique id ("T1059.001" -> "PowerShell"), its parent's name, or ''. */
export function techniqueName(id) {
  const key = String(id || '').toUpperCase().trim();
  return NAMES[key] || NAMES[key.split('.')[0]] || '';
}

/** "T1059.001 PowerShell", or the id alone when the name is not known. */
export function techniqueLabel(id) {
  const name = techniqueName(id);
  return name ? `${id} ${name}` : String(id);
}
