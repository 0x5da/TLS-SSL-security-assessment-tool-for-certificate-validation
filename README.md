## Certificate Auditor
*Created by 0x5da (toasty/OsintToast/WoahToast)*

TLS/SSL security assessment tool for certificate validation, cipher suite analysis, and HSTS/DNSSEC policy verification. Provides comprehensive baseline security audit of HTTPS endpoints with detailed findings.

### Why I Built This

Created for security engineers and infrastructure auditors who need systematic TLS/SSL posture assessment. Built to identify certificate expiration risks, weak ciphers, missing security headers, and chain validation issues—helping organizations avoid certificate outages and maintain cryptographic best practices across their HTTPS endpoints.

### What It Does

- **Certificate Analysis**: Validates certificate chain, expiration dates, issuer information
- **Cipher Audit**: Identifies supported cipher suites and protocol versions
- **Security Headers**: Checks HSTS, HPKP, and related HTTP security headers
- **Chain Validation**: Detects certificate chain verification failures
- **Hostname Matching**: Identifies CN/SAN mismatches
- **CVE Tracking**: Flags certificates nearing expiration or already expired

### How It Works

Initiates SSL/TLS connection to target and extracts certificate details from handshake. Certificate properties (subject, issuer, serial, dates, algorithms) are parsed and compared against expected values. Supported ciphers enumerated by attempting connections with different cipher restrictions. HTTP header inspection performed via separate HEAD request to check HSTS and related policies.

### Installation & Usage

```bash
pip install -r requirements.txt
python analyzer.py <target> [-p PORT] [-o OUTPUT]
```

**Arguments:**
- `target`: Target hostname or IP address
- `-p, --port`: TLS port number (default: 443)
- `-o, --output`: Export results to JSON file

**Examples:**
```bash
# Analyze default HTTPS endpoint
python analyzer.py example.com

# Custom port (e.g., 8443)
python analyzer.py internal.example.com -p 8443

# Generate detailed report
python analyzer.py target.com -o cert_audit.json
```

### Requirements

- Python 3.8+
- requests 2.28.0+
- urllib3 1.26.0+
- ssl (standard library)
- socket (standard library)

### Certificate Fields Analyzed

- Subject CN, O, C
- Issuer information
- Serial number
- Version (v1, v2, v3)
- Validity period (notBefore, notAfter)
- Public key size
- Signature algorithm (SHA256, SHA384, etc.)

### Issues Detected

| Issue | Severity | Description |
|-------|----------|-------------|
| EXPIRED_CERTIFICATE | CRITICAL | Certificate has already expired |
| CERT_EXPIRING_SOON | HIGH | Expires within 30 days |
| HOSTNAME_MISMATCH | MEDIUM | CN does not match target hostname |
| CHAIN_VERIFICATION_FAILED | HIGH | Certificate chain validation failure |
| WEAK_CIPHER | HIGH | RC4, DES, or other weak ciphers supported |
| MISSING_HSTS | MEDIUM | HSTS header absent |
| SSL_ERROR | HIGH | Handshake or protocol errors |

### Sample Output

```
======================================================================
SSL/TLS SECURITY ANALYSIS REPORT
======================================================================
Target: example.com:443

[Certificate Information]
  Subject: example.com
  Issuer: Let's Encrypt Authority X3
  Valid From: Jan 15 10:00:00 2024 GMT
  Valid Until: Apr 15 10:00:00 2024 GMT
  Days Remaining: 67
  Status: VALID

[Supported Ciphers]
  TLSv1.3: TLS_AES_256_GCM_SHA384 (256 bits)
  TLSv1.2: ECDHE-RSA-AES128-GCM-SHA256 (128 bits)

[Issues Found: 1]
  [MEDIUM] MISSING_HSTS
      HSTS header not present
```

### Notes

- Self-signed certificates will trigger warnings; this is expected for internal services
- Certificate chain verification skipped (verify_mode=CERT_NONE); use different context for strict validation
- Some servers disable weak ciphers; no weak ciphers detected is positive indicator
- HSTS check requires successful HTTP response; firewalls may block request
- Hostname matching is case-insensitive per RFC standards

### Common Issues & Workarounds

- **Timeout (5 sec default)**: Increase timeout for slow servers or high-latency networks
- **Connection refused**: Verify port number and firewall rules
- **Unable to get peer cert**: Server may reject client connection (expected for some configs)
- **No cipher information**: Some servers suppress cipher disclosure; not a security issue

### Limitations

- Does not perform CRL/OCSP revocation checking
- DNSSEC validation not implemented
- Does not check certificate transparency logs
- No support for mutual TLS (client certificate) scenarios
- Extended validation (EV) certificates not specially handled

### Advanced Usage

To validate strict certificate chain:
```python
import ssl

context = ssl.create_default_context()
context.verify_mode = ssl.CERT_REQUIRED
```

Replace in `_connect_ssl()` method for full validation mode.
