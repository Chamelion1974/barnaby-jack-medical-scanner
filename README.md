IoT & Medical Device Security Scanner
A Tribute to Barnaby Jack (1977-2013)
License: MIT Python 3.7+ Security

"Hacking to save lives, not take them" — Barnaby Jack

About This Project
This security scanner is a tribute to Barnaby Jack, the legendary security researcher who revolutionized IoT and medical device security. His groundbreaking demonstrations at Black Hat conferences exposed critical vulnerabilities in:

Pacemakers (2012) - Wirelessly delivered fatal shocks from 30 feet
Insulin Pumps (2011) - Remotely controlled dosages from 300 feet
ATMs (2010) - "Jackpotting" demonstrations
Barnaby's work directly led to FDA cybersecurity requirements for medical devices and saved countless lives through responsible disclosure.

This tool helps security researchers, medical device manufacturers, and healthcare organizations identify vulnerabilities before attackers do.

Features
Medical Device Vulnerability Detection
✅ Pacemaker/ICD security - Wireless protocol analysis
✅ Insulin pump vulnerabilities - RF communication testing
✅ Infusion pump exploits - Web interface assessment
✅ Ventilator security - Network exposure analysis
✅ Medical imaging - DICOM/PACS vulnerability scanning
✅ Patient monitors - Telemetry security testing
IoT & Embedded Device Security
✅ Default credential detection - Common device passwords
✅ Unencrypted protocol identification - Telnet, HTTP, FTP
✅ Wireless security assessment - Bluetooth, Zigbee, proprietary RF
✅ Firmware analysis - Hardcoded secrets, backdoors
✅ Network port scanning - Medical device protocols (HL7, Modbus)
✅ Web interface vulnerabilities - Command injection, XSS, SQL injection
Barnaby Jack-Style Attack Detection
Wireless Command Injection - Unencrypted/unauthenticated commands
Firmware Backdoors - Hidden debug modes and accounts
Remote Command Execution - Web and network interface exploits
Buffer Overflows - Memory corruption vulnerabilities
Replay Attacks - Missing nonce/timestamp protection
Installation
Requirements
Python 3.7 or higher
No external dependencies (uses Python standard library)
Optional: requests library for web interface testing
# Clone repository
git clone https://github.com/yourusername/barnaby-jack-medical-scanner.git
cd barnaby-jack-medical-scanner

# Install optional dependencies
pip install requests

# Make executable
chmod +x iot_medical_device_scanner.py
Usage
Network Scanning
Scan entire network range for medical/IoT devices:

python iot_medical_device_scanner.py --network 192.168.1.0/24
Device Scanning
Scan specific device for vulnerabilities:

python iot_medical_device_scanner.py --device 192.168.1.100
Firmware Analysis
Analyze device firmware for hardcoded secrets and backdoors:

python iot_medical_device_scanner.py --firmware firmware.bin
Example Output
╔═══════════════════════════════════════════════════════════════╗
║     IoT & MEDICAL DEVICE SECURITY SCANNER                    ║
║                                                               ║
║     In Memory of Barnaby Jack (1977-2013)                    ║
║     Pioneer of IoT and Medical Device Security Research      ║
║                                                               ║
║     "Hacking to save lives, not take them"                   ║
╚═══════════════════════════════════════════════════════════════╝

[+] Scanning network range: 192.168.1.0/24
[+] Discovered device: 192.168.1.100
[!] CRITICAL: Telnet enabled - unencrypted remote access
[!] HIGH: Default credentials detected
[!] HIGH: Medical device identified - Infusion Pump
[!] CRITICAL: Web interface exposed without authentication

CRITICAL RISK DEVICES:
  IP: 192.168.1.100
  Type: infusion_pump
  Risk Score: 65
  Critical Vulnerabilities:
    - Telnet enabled - unencrypted remote access
    - Potential default credentials
    - Web management interface accessible
Report Format
The scanner generates a JSON report (iot_medical_security_report.json):

{
  "scan_date": "2025-11-07T...",
  "devices_discovered": 15,
  "vulnerable_devices": 8,
  "critical_findings": 3,
  "detailed_findings": [
    {
      "ip": "192.168.1.100",
      "device_type": "infusion_pump",
      "risk_level": "CRITICAL",
      "risk_score": 65,
      "open_ports": [23, 80, 443],
      "vulnerabilities": [
        {
          "type": "Insecure Protocol",
          "severity": "CRITICAL",
          "description": "Telnet enabled - unencrypted remote access"
        }
      ]
    }
  ]
}
Medical Device Security Checklist
Based on Barnaby Jack's research and FDA guidance:

Design Phase
 Wireless communication encrypted (AES-256 minimum)
 Mutual authentication required for all commands
 No default credentials shipped with device
 Firmware signature verification implemented
 Secure boot enabled
Implementation
 No hardcoded secrets in firmware
 Input validation on all interfaces
 Secure cryptographic libraries used
 Rate limiting implemented
 Comprehensive audit logging
Testing
 Penetration testing completed
 Wireless security assessed
 Firmware analysis performed
 Default credential scan passed
 FDA cybersecurity compliance verified
Responsible Disclosure
This tool is designed for:

✅ Security researchers - Finding vulnerabilities responsibly ✅ Medical device manufacturers - Pre-release security testing ✅ Healthcare organizations - Network security assessments ✅ Penetration testers - Authorized security audits

If You Find a Critical Vulnerability
DO NOT publicly disclose immediately
DO document thoroughly with evidence
DO contact manufacturer's security team
DO notify ICS-CERT (CISA) at https://cisa.gov/ics-cert
DO allow 90 days for patching
DO coordinate disclosure timeline
Remember Barnaby's approach: Work with manufacturers, give time for patches, then disclose to protect users.

Legal & Ethical Use
⚠️ IMPORTANT: This tool is for authorized security testing only.

Authorized Use:

Your own devices
Client devices with written permission
Lab/research environments
Coordinated vulnerability disclosure programs
Unauthorized Use (Illegal):

Scanning networks without permission
Accessing devices without authorization
Exploiting discovered vulnerabilities
Disrupting medical device operations
Medical devices are life-critical systems. Unauthorized testing could harm patients.

Barnaby Jack's Legacy
His Impact on Medical Device Security
Before Barnaby:

Security through obscurity was standard
Default credentials were acceptable
Wireless was assumed secure
No FDA cybersecurity requirements
After Barnaby:

✅ FDA now requires cybersecurity in medical devices
✅ Manufacturers implement encryption by default
✅ Vulnerability disclosure programs established
✅ ICS-CERT tracks medical device vulnerabilities
✅ Security research on medical devices is mainstream
Key Lessons from Barnaby
"Security through obscurity is not security"

Use proven cryptographic standards
Open designs to peer review
"Default passwords are inexcusable"

Force password changes on first boot
No default credentials ever
"Wireless = Attack surface"

Encrypt ALL wireless communication
Authenticate ALL commands
"Responsible disclosure saves lives"

Work with manufacturers
Coordinate disclosure timelines
"Think like an attacker"

Threat modeling for every device
Red team testing before release
Resources
Standards & Guidance
FDA Premarket Cybersecurity Guidance
NIST NISTIR 8259 - IoT Device Cybersecurity
IEC 62443 - Industrial Security Standards
AAMI TIR57 - Medical Device Security
Vulnerability Databases
ICS-CERT Medical Device Advisories
NVD - Medical Device CVEs
FDA Safety Communications
Research
Barnaby Jack's Black Hat presentations (archived)
"Security and Privacy for Implantable Medical Devices" (IEEE)
"Pacemakers and Implantable Cardiac Defibrillators" security research
Contributing
Contributions that honor Barnaby's legacy of responsible security research are welcome!

How to Contribute
Fork the repository
Create a feature branch (git checkout -b feature/NewDetection)
Add detection capabilities or improve documentation
Test thoroughly (never test on production medical devices)
Submit a pull request
Contribution Guidelines
Focus on detection, not exploitation
Follow responsible disclosure principles
Document all detection methods
Include test cases
Update documentation
License
MIT License - See LICENSE file for details.

This project is dedicated to the public domain for the advancement of medical device security and patient safety.

Acknowledgments
Barnaby Jack (1977-2013)

Pioneer of IoT and medical device security
Black Hat presenter and security legend
Advocate for responsible disclosure
Protector of patient safety through security research
"I don't do this for glory. I don't do this for fame. I do this because it needs to be done."

Disclaimer
This tool is provided for educational and authorized security testing purposes only. The authors and contributors are not responsible for misuse or damage caused by this tool.

Medical devices are life-critical systems. Always:

Obtain proper authorization before testing
Never test production medical devices
Report vulnerabilities responsibly
Prioritize patient safety above all else
In memory of Barnaby Jack, who showed us that hackers can be heroes.

Contact
For questions about responsible disclosure or security research:

ICS-CERT: https://cisa.gov/ics-cert
FDA: https://www.fda.gov/medical-devices/digital-health-center-excellence/cybersecurity
"Hack to save lives."

Rest in Peace, Barnaby Jack. Your work continues to save lives every day.

Star this repo if Barnaby's work inspired you! ⭐
