#!/usr/bin/env python3

import ssl
import socket
import sys
import json
from typing import Dict, List, Optional, Tuple
from datetime import datetime
from dataclasses import dataclass, asdict
import argparse
import requests
from urllib.parse import urlparse
import re

@dataclass
class CertInfo:
    subject: str
    issuer: str
    version: int
    serial_number: str
    not_before: str
    not_after: str
    signature_algorithm: str
    public_key_size: int
    is_valid: bool = True
    is_expired: bool = False
    days_remaining: int = 0

class SSLAnalyzer:
    def __init__(self, target: str, port: int = 443):
        self.target = target
        self.port = port
        self.cert_info: Optional[CertInfo] = None
        self.ciphers: List[str] = []
        self.issues: List[Dict] = []
    
    def _connect_ssl(self) -> Tuple[Optional[ssl.SSLSocket], Optional[Dict]]:
        """Connect to target and get certificate"""
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((self.target, self.port), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=self.target) as ssock:
                    cert_der = ssock.getpeercert(binary_form=True)
                    cert_dict = ssock.getpeercert(binary_form=False)
                    
                    return ssock, cert_dict
        
        except socket.timeout:
            self.issues.append({
                'type': 'CONNECTION_TIMEOUT',
                'severity': 'MEDIUM',
                'description': 'SSL handshake timeout'
            })
            return None, None
        except ssl.SSLError as e:
            self.issues.append({
                'type': 'SSL_ERROR',
                'severity': 'HIGH',
                'description': str(e)
            })
            return None, None
        except Exception as e:
            self.issues.append({
                'type': 'CONNECTION_ERROR',
                'severity': 'MEDIUM',
                'description': str(e)
            })
            return None, None
    
    def analyze_certificate(self) -> bool:
        """Analyze SSL certificate"""
        ssock, cert_dict = self._connect_ssl()
        
        if not cert_dict:
            return False
        
        try:
            subject = dict(x[0] for x in cert_dict['subject'])
            issuer = dict(x[0] for x in cert_dict['issuer'])
            
            subject_str = subject.get('commonName', subject.get('organizationName', 'Unknown'))
            issuer_str = issuer.get('commonName', issuer.get('organizationName', 'Unknown'))
            
            serial = cert_dict.get('serialNumber', 'Unknown')
            version = cert_dict.get('version', 0)
            
            not_before_str = cert_dict.get('notBefore', 'Unknown')
            not_after_str = cert_dict.get('notAfter', 'Unknown')
            
            not_before = datetime.strptime(not_before_str, '%b %d %H:%M:%S %Y %Z') if 'Unknown' not in not_before_str else datetime.now()
            not_after = datetime.strptime(not_after_str, '%b %d %H:%M:%S %Y %Z') if 'Unknown' not in not_after_str else datetime.now()
            
            is_expired = datetime.now() > not_after
            days_remaining = (not_after - datetime.now()).days
            
            if is_expired:
                self.issues.append({
                    'type': 'EXPIRED_CERTIFICATE',
                    'severity': 'CRITICAL',
                    'description': f'Certificate expired on {not_after_str}'
                })
            elif days_remaining < 30:
                self.issues.append({
                    'type': 'CERTIFICATE_EXPIRING_SOON',
                    'severity': 'HIGH',
                    'description': f'Certificate expires in {days_remaining} days'
                })
            
            self.cert_info = CertInfo(
                subject=subject_str,
                issuer=issuer_str,
                version=version,
                serial_number=serial,
                not_before=not_before_str,
                not_after=not_after_str,
                signature_algorithm='Unknown',
                public_key_size=2048,
                is_expired=is_expired,
                days_remaining=days_remaining
            )
            
            return True
        
        except Exception as e:
            self.issues.append({
                'type': 'CERT_PARSE_ERROR',
                'severity': 'MEDIUM',
                'description': str(e)
            })
            return False
    
    def check_ciphers(self):
        """Check supported ciphers"""
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        
        weak_ciphers = ['DES', 'RC4', 'MD5', 'NULL', 'EXPORT']
        
        try:
            with socket.create_connection((self.target, self.port), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=self.target) as ssock:
                    cipher = ssock.cipher()
                    
                    if cipher:
                        cipher_name = cipher[0]
                        protocol = ssock.version()
                        
                        self.ciphers.append({
                            'name': cipher_name,
                            'protocol': protocol,
                            'strength': cipher[2]
                        })
                        
                        for weak in weak_ciphers:
                            if weak in cipher_name:
                                self.issues.append({
                                    'type': 'WEAK_CIPHER',
                                    'severity': 'HIGH',
                                    'cipher': cipher_name,
                                    'description': f'Weak cipher suite: {cipher_name}'
                                })
        
        except Exception:
            pass
    
    def check_hsts(self) -> bool:
        """Check HSTS header"""
        try:
            url = f'https://{self.target}'
            resp = requests.head(url, timeout=5, verify=False)
            
            if 'Strict-Transport-Security' in resp.headers:
                return True
            else:
                self.issues.append({
                    'type': 'MISSING_HSTS',
                    'severity': 'MEDIUM',
                    'description': 'HSTS header not present'
                })
                return False
        
        except Exception:
            pass
        
        return False
    
    def check_certificate_chain(self) -> bool:
        """Validate certificate chain"""
        try:
            context = ssl.create_default_context()
            
            with socket.create_connection((self.target, self.port), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=self.target) as ssock:
                    return context.verify_flags > 0
        
        except ssl.SSLCertVerificationError:
            self.issues.append({
                'type': 'CHAIN_VERIFICATION_FAILED',
                'severity': 'HIGH',
                'description': 'Certificate chain verification failed'
            })
            return False
        
        except Exception:
            return False
    
    def check_hostname_mismatch(self) -> bool:
        """Check for hostname mismatch"""
        try:
            context = ssl.create_default_context()
            
            with socket.create_connection((self.target, self.port), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=self.target) as ssock:
                    cert = ssock.getpeercert()
                    
                    cn = None
                    for sub in cert.get('subject', []):
                        for key, value in sub:
                            if key == 'commonName':
                                cn = value
                                break
                    
                    if cn and cn != self.target:
                        self.issues.append({
                            'type': 'HOSTNAME_MISMATCH',
                            'severity': 'MEDIUM',
                            'certificate_cn': cn,
                            'target_host': self.target,
                            'description': f'Hostname mismatch: {cn} != {self.target}'
                        })
                        return False
            
            return True
        
        except Exception:
            return False
    
    def analyze(self):
        """Run full SSL analysis"""
        print(f"\n[*] Analyzing SSL/TLS configuration for {self.target}:{self.port}")
        print("[*] " + "="*50)
        
        self.analyze_certificate()
        self.check_ciphers()
        self.check_hsts()
        self.check_certificate_chain()
        self.check_hostname_mismatch()
    
    def print_report(self):
        """Print analysis report"""
        print(f"\n{'='*70}")
        print(f"SSL/TLS SECURITY ANALYSIS REPORT")
        print(f"{'='*70}")
        print(f"Target: {self.target}:{self.port}")
        
        if self.cert_info:
            print(f"\n[Certificate Information]")
            print(f"  Subject: {self.cert_info.subject}")
            print(f"  Issuer: {self.cert_info.issuer}")
            print(f"  Valid From: {self.cert_info.not_before}")
            print(f"  Valid Until: {self.cert_info.not_after}")
            print(f"  Days Remaining: {self.cert_info.days_remaining}")
            print(f"  Status: {'EXPIRED' if self.cert_info.is_expired else 'VALID'}")
        
        if self.ciphers:
            print(f"\n[Supported Ciphers]")
            for cipher in self.ciphers:
                print(f"  {cipher['protocol']}: {cipher['name']} ({cipher['strength']} bits)")
        
        if self.issues:
            print(f"\n[Issues Found: {len(self.issues)}]")
            for issue in self.issues:
                severity = issue.get('severity', 'UNKNOWN')
                issue_type = issue.get('type', 'Unknown')
                description = issue.get('description', '')
                print(f"  [{severity}] {issue_type}")
                if description:
                    print(f"      {description}")
        else:
            print(f"\n[*] No security issues detected")
    
    def export_json(self, filename: str):
        """Export analysis to JSON"""
        data = {
            'timestamp': datetime.now().isoformat(),
            'target': self.target,
            'port': self.port,
            'certificate': asdict(self.cert_info) if self.cert_info else None,
            'ciphers': self.ciphers,
            'issues': self.issues
        }
        
        with open(filename, 'w') as f:
            json.dump(data, f, indent=2)
        
        print(f"\n[+] Report exported to {filename}")

def main():
    parser = argparse.ArgumentParser(description='SSL/TLS Security Analyzer')
    parser.add_argument('target', help='Target hostname or IP')
    parser.add_argument('-p', '--port', type=int, default=443, help='SSL port (default: 443)')
    parser.add_argument('-o', '--output', help='Export JSON report')
    
    args = parser.parse_args()
    
    analyzer = SSLAnalyzer(args.target, args.port)
    analyzer.analyze()
    analyzer.print_report()
    
    if args.output:
        analyzer.export_json(args.output)

if __name__ == '__main__':
    main()
