#!/usr/bin/env python3
"""
IoT and Medical Device Security Scanner
Detects vulnerabilities in IoT, medical devices, and embedded systems
Inspired by Barnaby Jack's groundbreaking security research

Covers:
- Medical device vulnerabilities (pacemakers, insulin pumps, infusion pumps)
- IoT device security issues
- Embedded system vulnerabilities
- Industrial control systems (ICS/SCADA)
- Wireless medical device attacks
- Default credentials and hardcoded secrets
"""

import os
import sys
import json
import socket
import logging
import hashlib
import requests
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Set, Tuple
from collections import defaultdict
import subprocess
import re

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('iot_medical_scanner.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


class IoTMedicalDeviceScanner:
    """Scans for IoT and medical device vulnerabilities"""

    # Known vulnerable medical device ports and protocols
    MEDICAL_DEVICE_PORTS = {
        20000: 'GE Healthcare Telnet',
        104: 'IEC 60870-5-104 (SCADA)',
        502: 'Modbus TCP (Medical Equipment)',
        2404: 'IEC 61850 (Medical Devices)',
        4840: 'OPC UA (Medical/Industrial)',
        11112: 'ACE/gr (Medical Imaging)',
        2575: 'HL7 (Healthcare Data)',
        8080: 'Web Interface (often unsecured)',
        23: 'Telnet (legacy medical devices)',
        21: 'FTP (firmware updates)',
        22: 'SSH (often weak credentials)',
        80: 'HTTP (web interfaces)',
        443: 'HTTPS (sometimes with weak TLS)',
        161: 'SNMP (device management)',
        445: 'SMB (network shares)',
        3389: 'RDP (remote desktop)',
        5900: 'VNC (remote access)',
    }

    # Default credentials for medical/IoT devices (examples - DO NOT USE FOR ATTACK)
    DEFAULT_CREDENTIALS = [
        ('admin', 'admin'),
        ('admin', 'password'),
        ('admin', '1234'),
        ('admin', '12345'),
        ('root', 'root'),
        ('root', 'password'),
        ('service', 'service'),
        ('tech', 'tech'),
        ('administrator', 'administrator'),
        ('user', 'user'),
        ('guest', 'guest'),
        ('default', 'default'),
        ('', ''),  # Blank password
    ]

    # Known vulnerable device types
    VULNERABLE_DEVICE_PATTERNS = {
        'pacemaker': [
            'implantable cardiac device',
            'pacemaker',
            'ICD',
            'defibrillator',
            'cardiac rhythm management'
        ],
        'insulin_pump': [
            'insulin pump',
            'glucose monitor',
            'continuous glucose',
            'CGM',
            'diabetes management'
        ],
        'infusion_pump': [
            'infusion pump',
            'IV pump',
            'patient controlled analgesia',
            'PCA pump',
            'smart pump'
        ],
        'ventilator': [
            'ventilator',
            'respirator',
            'breathing machine',
            'anesthesia machine'
        ],
        'imaging': [
            'X-ray',
            'CT scanner',
            'MRI',
            'ultrasound',
            'PACS',
            'medical imaging'
        ],
        'monitor': [
            'patient monitor',
            'vital signs',
            'bedside monitor',
            'telemetry'
        ]
    }

    # Wireless protocols vulnerable to attacks
    WIRELESS_PROTOCOLS = {
        'bluetooth': {
            'vulnerabilities': ['BlueBorne', 'KNOB', 'pairing bypass'],
            'severity': 'HIGH'
        },
        'zigbee': {
            'vulnerabilities': ['key extraction', 'replay attacks'],
            'severity': 'HIGH'
        },
        'wifi': {
            'vulnerabilities': ['WEP cracking', 'WPA2 KRACK', 'Evil Twin'],
            'severity': 'MEDIUM'
        },
        'nfc': {
            'vulnerabilities': ['eavesdropping', 'relay attacks'],
            'severity': 'MEDIUM'
        },
        'rfid': {
            'vulnerabilities': ['cloning', 'eavesdropping'],
            'severity': 'MEDIUM'
        },
        'proprietary': {
            'vulnerabilities': ['no encryption', 'weak authentication'],
            'severity': 'CRITICAL'
        }
    }

    # Firmware vulnerability indicators
    FIRMWARE_VULNERABILITIES = [
        'hardcoded credentials',
        'backdoor accounts',
        'debug interfaces enabled',
        'unencrypted firmware',
        'unsigned firmware updates',
        'buffer overflows',
        'command injection',
        'SQL injection',
        'cross-site scripting',
        'insecure protocols (telnet, FTP, HTTP)',
        'weak encryption',
        'no authentication',
        'default passwords',
        'plaintext passwords in config',
    ]

    # Barnaby Jack-style attack patterns to detect
    JACK_STYLE_VULNERABILITIES = {
        'wireless_attack': {
            'description': 'Wireless command injection (like pacemaker attacks)',
            'indicators': ['open wireless', 'no authentication', 'unencrypted commands'],
            'severity': 'CRITICAL'
        },
        'firmware_backdoor': {
            'description': 'Hardcoded backdoors in firmware',
            'indicators': ['backdoor account', 'hidden user', 'debug mode'],
            'severity': 'CRITICAL'
        },
        'command_injection': {
            'description': 'Remote command execution vulnerability',
            'indicators': ['web interface', 'parameter injection', 'shell access'],
            'severity': 'CRITICAL'
        },
        'buffer_overflow': {
            'description': 'Memory corruption vulnerabilities',
            'indicators': ['strcpy', 'gets', 'unsafe memory operations'],
            'severity': 'HIGH'
        },
        'replay_attack': {
            'description': 'Command replay vulnerability',
            'indicators': ['no nonce', 'no timestamp', 'replayable commands'],
            'severity': 'HIGH'
        }
    }

    def __init__(self):
        self.findings = []
        self.devices_discovered = []
        self.vulnerabilities_found = 0

    def scan_network_range(self, network: str) -> List[Dict]:
        """Scan network range for medical/IoT devices"""
        logger.info(f"Scanning network range: {network}")

        # Parse network (e.g., 192.168.1.0/24)
        base_ip = '.'.join(network.split('.')[:3])

        for i in range(1, 255):
            ip = f"{base_ip}.{i}"
            self.scan_device(ip)

        return self.findings

    def scan_device(self, ip: str):
        """Scan individual device for vulnerabilities"""
        logger.info(f"Scanning device: {ip}")

        device_info = {
            'ip': ip,
            'open_ports': [],
            'services': {},
            'vulnerabilities': [],
            'device_type': 'unknown',
            'risk_score': 0
        }

        # Port scanning
        for port, service in self.MEDICAL_DEVICE_PORTS.items():
            if self.check_port(ip, port):
                device_info['open_ports'].append(port)
                device_info['services'][port] = service

                # Check for specific vulnerabilities on this port
                self.check_port_vulnerabilities(ip, port, device_info)

        if device_info['open_ports']:
            self.devices_discovered.append(device_info)

            # Additional checks
            self.check_default_credentials(ip, device_info)
            self.check_web_interface(ip, device_info)
            self.identify_device_type(device_info)

            # Calculate risk
            device_info['risk_score'] = self.calculate_risk_score(device_info)
            device_info['risk_level'] = self.get_risk_level(device_info['risk_score'])

            if device_info['vulnerabilities']:
                self.findings.append(device_info)

    def check_port(self, ip: str, port: int, timeout: float = 1.0) -> bool:
        """Check if port is open"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            sock.close()
            return result == 0
        except Exception:
            return False

    def check_port_vulnerabilities(self, ip: str, port: int, device_info: Dict):
        """Check for vulnerabilities on specific ports"""

        # Telnet (port 23) - unencrypted, often default credentials
        if port == 23:
            device_info['vulnerabilities'].append({
                'type': 'Insecure Protocol',
                'severity': 'CRITICAL',
                'description': 'Telnet enabled - unencrypted remote access',
                'cve': 'N/A',
                'mitigation': 'Disable Telnet, use SSH instead'
            })

        # HTTP (port 80) - unencrypted web interface
        elif port == 80:
            device_info['vulnerabilities'].append({
                'type': 'Unencrypted Web Interface',
                'severity': 'HIGH',
                'description': 'HTTP web interface - credentials sent in plaintext',
                'mitigation': 'Use HTTPS only'
            })

        # FTP (port 21) - unencrypted file transfer
        elif port == 21:
            device_info['vulnerabilities'].append({
                'type': 'Insecure File Transfer',
                'severity': 'HIGH',
                'description': 'FTP enabled - unencrypted firmware updates possible',
                'mitigation': 'Use SFTP or FTPS'
            })

        # SNMP (port 161) - often default community strings
        elif port == 161:
            device_info['vulnerabilities'].append({
                'type': 'SNMP Exposure',
                'severity': 'MEDIUM',
                'description': 'SNMP enabled - device information exposure',
                'mitigation': 'Use SNMPv3 with authentication'
            })

        # VNC (port 5900) - often no authentication
        elif port == 5900:
            device_info['vulnerabilities'].append({
                'type': 'Remote Desktop Exposure',
                'severity': 'CRITICAL',
                'description': 'VNC enabled - possible remote access without authentication',
                'mitigation': 'Require strong authentication, use VPN'
            })

    def check_default_credentials(self, ip: str, device_info: Dict):
        """Check for default credentials (passive detection only)"""
        # Note: This is detection-only, not active exploitation
        if 23 in device_info['open_ports'] or 22 in device_info['open_ports']:
            device_info['vulnerabilities'].append({
                'type': 'Potential Default Credentials',
                'severity': 'HIGH',
                'description': 'Device may use default credentials (common in medical devices)',
                'recommendation': 'Verify credentials have been changed from defaults',
                'mitigation': 'Change all default passwords immediately'
            })

    def check_web_interface(self, ip: str, device_info: Dict):
        """Check web interface for vulnerabilities"""
        if 80 not in device_info['open_ports'] and 443 not in device_info['open_ports']:
            return

        try:
            # Try HTTP first
            url = f"http://{ip}"
            response = requests.get(url, timeout=3, verify=False)

            # Check for common vulnerabilities
            if 'admin' in response.text.lower() or 'login' in response.text.lower():
                device_info['vulnerabilities'].append({
                    'type': 'Web Interface Exposed',
                    'severity': 'MEDIUM',
                    'description': 'Web management interface accessible',
                    'url': url
                })

            # Check for common medical device web interfaces
            for device_type, patterns in self.VULNERABLE_DEVICE_PATTERNS.items():
                for pattern in patterns:
                    if pattern.lower() in response.text.lower():
                        device_info['device_type'] = device_type
                        device_info['vulnerabilities'].append({
                            'type': 'Medical Device Identified',
                            'severity': 'HIGH',
                            'description': f'Identified as {device_type} - requires FDA compliance review',
                            'device_type': device_type
                        })

        except Exception as e:
            logger.debug(f"Could not check web interface for {ip}: {e}")

    def identify_device_type(self, device_info: Dict):
        """Identify device type based on open ports and services"""
        open_ports = set(device_info['open_ports'])

        # Medical imaging (DICOM, PACS)
        if 11112 in open_ports or 'PACS' in str(device_info['services']):
            device_info['device_type'] = 'medical_imaging'

        # HL7 healthcare data
        elif 2575 in open_ports:
            device_info['device_type'] = 'healthcare_data_system'

        # ICS/SCADA
        elif 502 in open_ports or 104 in open_ports:
            device_info['device_type'] = 'industrial_control'

        # General IoT
        elif 8080 in open_ports or 80 in open_ports:
            device_info['device_type'] = 'iot_device'

    def scan_firmware(self, firmware_path: Path) -> List[Dict]:
        """Scan firmware for vulnerabilities"""
        logger.info(f"Scanning firmware: {firmware_path}")

        findings = []

        try:
            # Read firmware (if it's a text/script file)
            with open(firmware_path, 'rb') as f:
                firmware_data = f.read()

            # Convert to string for text analysis
            try:
                firmware_text = firmware_data.decode('utf-8', errors='ignore')
            except:
                firmware_text = firmware_data.decode('latin-1', errors='ignore')

            # Check for hardcoded credentials
            cred_patterns = [
                r'password\s*=\s*["\']([^"\']+)["\']',
                r'passwd\s*=\s*["\']([^"\']+)["\']',
                r'pwd\s*=\s*["\']([^"\']+)["\']',
                r'admin.*password.*["\']([^"\']+)["\']',
                r'username\s*=\s*["\']([^"\']+)["\'].*password\s*=\s*["\']([^"\']+)["\']',
            ]

            for pattern in cred_patterns:
                matches = re.findall(pattern, firmware_text, re.IGNORECASE)
                if matches:
                    findings.append({
                        'type': 'Hardcoded Credentials',
                        'severity': 'CRITICAL',
                        'description': 'Hardcoded passwords found in firmware',
                        'count': len(matches),
                        'file': str(firmware_path)
                    })
                    break

            # Check for backdoor indicators
            backdoor_patterns = [
                'backdoor', 'debug_mode', 'hidden_user', 'secret_admin',
                'maintenance_mode', 'factory_reset', 'master_password'
            ]

            for pattern in backdoor_patterns:
                if pattern in firmware_text.lower():
                    findings.append({
                        'type': 'Potential Backdoor',
                        'severity': 'CRITICAL',
                        'description': f'Backdoor indicator found: {pattern}',
                        'indicator': pattern,
                        'file': str(firmware_path)
                    })

            # Check for insecure functions
            dangerous_functions = [
                'strcpy', 'strcat', 'gets', 'sprintf', 'vsprintf',
                'system(', 'exec(', 'eval(', 'shell_exec'
            ]

            dangerous_count = 0
            for func in dangerous_functions:
                dangerous_count += firmware_text.count(func)

            if dangerous_count > 5:
                findings.append({
                    'type': 'Insecure Code Patterns',
                    'severity': 'HIGH',
                    'description': f'Found {dangerous_count} potentially dangerous function calls',
                    'count': dangerous_count,
                    'file': str(firmware_path)
                })

            # Check for unencrypted sensitive data
            sensitive_patterns = [
                r'\d{3}-\d{2}-\d{4}',  # SSN
                r'\d{16}',  # Credit card
                r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}',  # Email
            ]

            for pattern in sensitive_patterns:
                matches = re.findall(pattern, firmware_text)
                if matches and len(matches) > 3:
                    findings.append({
                        'type': 'Sensitive Data Exposure',
                        'severity': 'HIGH',
                        'description': 'Potential sensitive data found in firmware',
                        'file': str(firmware_path)
                    })

        except Exception as e:
            logger.error(f"Error scanning firmware: {e}")

        return findings

    def check_wireless_security(self, device_info: Dict):
        """Check for wireless protocol vulnerabilities"""
        # This would require specialized hardware/tools
        # Provide recommendations based on device type

        if device_info.get('device_type') in ['pacemaker', 'insulin_pump', 'monitor']:
            device_info['vulnerabilities'].append({
                'type': 'Wireless Security Concern',
                'severity': 'CRITICAL',
                'description': 'Medical device with wireless capability - verify encryption and authentication',
                'barnaby_jack_risk': True,
                'recommendations': [
                    'Verify wireless protocol encryption',
                    'Check for command authentication',
                    'Test for replay attacks',
                    'Ensure firmware signature verification'
                ]
            })

    def calculate_risk_score(self, device_info: Dict) -> int:
        """Calculate risk score for device"""
        score = 0

        # Base score for being discoverable
        score += 10

        # Open ports
        score += len(device_info['open_ports']) * 2

        # Vulnerabilities
        for vuln in device_info['vulnerabilities']:
            severity = vuln.get('severity', 'LOW')
            if severity == 'CRITICAL':
                score += 20
            elif severity == 'HIGH':
                score += 10
            elif severity == 'MEDIUM':
                score += 5
            elif severity == 'LOW':
                score += 2

        # Medical device gets higher risk
        if 'medical' in device_info.get('device_type', ''):
            score += 20

        return score

    def get_risk_level(self, score: int) -> str:
        """Get risk level from score"""
        if score >= 50:
            return 'CRITICAL'
        elif score >= 30:
            return 'HIGH'
        elif score >= 15:
            return 'MEDIUM'
        elif score > 0:
            return 'LOW'
        return 'CLEAN'

    def generate_report(self, output_file: str = 'iot_medical_security_report.json'):
        """Generate security report"""

        # Group by device type and risk level
        by_type = defaultdict(list)
        by_risk = defaultdict(list)

        for device in self.findings:
            by_type[device['device_type']].append(device)
            by_risk[device['risk_level']].append(device)

        summary = {
            'scan_date': datetime.now().isoformat(),
            'devices_discovered': len(self.devices_discovered),
            'vulnerable_devices': len(self.findings),
            'devices_by_type': {k: len(v) for k, v in by_type.items()},
            'devices_by_risk': {k: len(v) for k, v in by_risk.items()},
            'critical_findings': len(by_risk['CRITICAL']),
            'barnaby_jack_tribute': 'In memory of Barnaby Jack - pioneer of IoT/medical device security',
            'detailed_findings': self.findings
        }

        with open(output_file, 'w') as f:
            json.dump(summary, f, indent=2)

        logger.info(f"Report saved to {output_file}")

        # Print summary
        print("\n" + "="*70)
        print("IoT & MEDICAL DEVICE SECURITY REPORT")
        print("In Memory of Barnaby Jack (1977-2013)")
        print("="*70)
        print(f"Scan Date: {summary['scan_date']}")
        print(f"Devices Discovered: {summary['devices_discovered']}")
        print(f"Vulnerable Devices: {summary['vulnerable_devices']}")
        print(f"CRITICAL Findings: {summary['critical_findings']}")
        print("="*70)

        if summary['devices_by_type']:
            print("\nDEVICES BY TYPE:")
            print("-"*70)
            for device_type, count in summary['devices_by_type'].items():
                print(f"  {device_type}: {count}")

        if summary['devices_by_risk']:
            print("\nDEVICES BY RISK LEVEL:")
            print("-"*70)
            for risk_level in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
                count = summary['devices_by_risk'].get(risk_level, 0)
                if count > 0:
                    print(f"  {risk_level}: {count}")

        # Print critical devices
        critical_devices = by_risk.get('CRITICAL', [])
        if critical_devices:
            print("\nCRITICAL RISK DEVICES:")
            print("-"*70)
            for device in critical_devices[:5]:
                print(f"\n  IP: {device['ip']}")
                print(f"  Type: {device['device_type']}")
                print(f"  Risk Score: {device['risk_score']}")
                print(f"  Open Ports: {', '.join(map(str, device['open_ports']))}")
                print("  Critical Vulnerabilities:")
                critical_vulns = [v for v in device['vulnerabilities'] if v['severity'] == 'CRITICAL']
                for vuln in critical_vulns[:3]:
                    print(f"    - {vuln['description']}")

        print("\n" + "="*70)
        print("\nBARNABY JACK'S LEGACY - KEY LESSONS:")
        print("-"*70)
        print("1. Medical devices must have encrypted wireless communication")
        print("2. All firmware updates must be cryptographically signed")
        print("3. Default credentials are inexcusable in medical devices")
        print("4. Security through obscurity is not security")
        print("5. Responsible disclosure saves lives")
        print("\nRECOMMENDATIONS:")
        print("- Segment medical devices on separate network")
        print("- Implement wireless IDS for medical device monitoring")
        print("- Regular firmware security audits")
        print("- Follow FDA guidance on medical device cybersecurity")
        print("- Implement defense-in-depth strategies")
        print("="*70)

        return summary


def main():
    """Main execution"""
    print("""
    ╔═══════════════════════════════════════════════════════════════╗
    ║     IoT & MEDICAL DEVICE SECURITY SCANNER                    ║
    ║                                                               ║
    ║     In Memory of Barnaby Jack (1977-2013)                    ║
    ║     Pioneer of IoT and Medical Device Security Research      ║
    ║                                                               ║
    ║     "Hacking to save lives, not take them"                   ║
    ╚═══════════════════════════════════════════════════════════════╝
    """)

    if len(sys.argv) < 2:
        print("Usage:")
        print("  Network scan: python iot_medical_device_scanner.py --network 192.168.1.0/24")
        print("  Device scan:  python iot_medical_device_scanner.py --device 192.168.1.100")
        print("  Firmware scan: python iot_medical_device_scanner.py --firmware /path/to/firmware.bin")
        sys.exit(1)

    scanner = IoTMedicalDeviceScanner()

    if '--network' in sys.argv:
        network = sys.argv[sys.argv.index('--network') + 1]
        scanner.scan_network_range(network)

    elif '--device' in sys.argv:
        ip = sys.argv[sys.argv.index('--device') + 1]
        scanner.scan_device(ip)

    elif '--firmware' in sys.argv:
        firmware_path = Path(sys.argv[sys.argv.index('--firmware') + 1])
        findings = scanner.scan_firmware(firmware_path)
        scanner.findings.extend(findings)

    scanner.generate_report()

    print("\nScan complete. Check iot_medical_security_report.json for detailed results.")
    print("\n\"The best way to prevent attacks is to think like an attacker.\" - Barnaby Jack")


if __name__ == '__main__':
    main()
