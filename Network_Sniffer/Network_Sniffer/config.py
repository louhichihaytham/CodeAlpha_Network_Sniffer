RING_SIZE = 3000          # packets kept in memory for the table
TIMELINE_SECONDS = 90     # seconds of history on the traffic chart
SCAN_PORTS = 20           # distinct ports from one source within SCAN_WINDOW => alert
SCAN_WINDOW = 10
SYN_FLOOD_PPS = 300       # SYN-only packets per second => alert
ALERT_COOLDOWN = 60

WELL_KNOWN = {20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
              53: "dns", 67: "dhcp", 68: "dhcp", 80: "http", 110: "pop3",
              123: "ntp", 135: "msrpc", 137: "netbios", 139: "netbios",
              143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "smb",
              465: "smtps", 514: "syslog", 587: "submission", 993: "imaps",
              995: "pop3s", 1433: "mssql", 1900: "ssdp", 3306: "mysql",
              3389: "rdp", 5353: "mdns", 5432: "postgres", 6379: "redis",
              8080: "http-alt", 8443: "https-alt"}

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ")
ICMP_TYPES = {0: "Echo reply", 3: "Unreachable", 5: "Redirect", 8: "Echo request",
              11: "Time exceeded"}
