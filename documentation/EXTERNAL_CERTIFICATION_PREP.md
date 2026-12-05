# Preparing for an independent assessment

CIPHER has **not** been assessed, audited or certified by any third party. Its built-in auditor produces an
internal self-assessment (Levels 0–3). Level 4 ("External") is reserved for an assessment by a qualified
independent party, and CIPHER never awards it to itself. This document lists what such an assessor would need, and
what CIPHER can and cannot provide.

## What kind of assessment fits

CIPHER is a single-user desktop application with no server, no accounts and no organisation behind it. This
affects which kinds of assessment make sense:

| Assessment | Fit | Notes |
| --- | --- | --- |
| Independent code review and penetration test of the application | **Best fit** | Scope: the cryptographic construction and file format, the local web server and its session model, the frontend, the key store, packaging. Can be done against OWASP ASVS 5.0 (Level 2 or 3 as the target). |
| Cryptographic design review | **Strongly recommended** | By a cryptographer: STREAM construction, AAD binding, header validation, KDF parameters, v1/v2 compatibility. |
| FIPS 140-3 validation | Not directly | CIPHER is not a cryptographic module. It relies on OpenSSL through `cryptography`. A FIPS-validated OpenSSL build could be used, but that would not validate CIPHER itself. Argon2id is not a NIST-approved KDF. |
| ISO/IEC 27001 certification | Not applicable to the software | It certifies an organisation's information security management system, not a product. The Annex A mapping in `frameworks.json` only helps an organisation that uses CIPHER. |
| SOC 2 | Not applicable | It applies to service organisations. CIPHER is not a service. |
| Common Criteria | Possible but heavy | It would need a Protection Profile (for example, for application software or file encryption) and an accredited laboratory. |

## The evidence package

From a source checkout of the release tag:

```bash
python -m pip install -r requirements-dev.txt
python -m backend.audit --data-dir ./assessment-data run --online --tests \
    --json evidence/cipher-audit.json --pdf evidence/cipher-audit.pdf
python -m backend.audit --data-dir ./assessment-data verify-chain > evidence/chain.txt
python -m backend.audit --data-dir ./assessment-data export --full --json evidence/cipher-audit-history.json
```

Give the assessor these items:

1. **The source** at the release tag, with `git log` and the signed or checksummed release assets
   (`SHA256SUMS.txt`).
2. **The audit export** (`cipher-audit.json`, signed) and the PDF report. Tell the assessor the key fingerprint
   through a separate channel, so that `verify-export --fingerprint` is meaningful.
3. **The CI artifacts** for the release (`reports-*` per platform): JUnit XML of the test suite, pip-audit, the
   build environment, and the CI audit report.
4. **The design documents:** CRYPTOGRAPHY.md, FILE_FORMAT.md, THREAT_MODEL.md, SECURITY.md, ARCHITECTURE.md and
   API.md.
5. **The known issues:**
   - LIMITATIONS.md;
   - SECURITY_ASSESSMENT_2.2.md;
   - the open findings (`python -m backend.audit findings --all`), including every triage justification.
     **Assessors should check those justifications rather than trust them.**
6. **The SBOM** (CycloneDX 1.5, inside the audit export under `deps.sbom`) and `requirements.lock`.
7. **The framework mapping** (`frameworks.json` and the Framework mapping page). It is a starting point for the
   assessor's own mapping, not a compliance statement.

## What the assessor should not rely on

- **The internal levels.** They are computed from checks written by the same authors as the code.
- **"Verified" control statuses.** They mean only that the mapped automated checks passed.
- **Triage decisions** (false positive or accepted risk). They are the authors' own judgement.
- **The packaged executables matching the source.** Builds are not reproducible. The bundled
  `SOURCE_MANIFEST.json` describes the source copy shipped inside the package, not the compiled bytecode.

## Areas that need a professional

These are listed in SECURITY.md ("Items needing professional review") and SECURITY_ASSESSMENT_2.2.md:

- the construction and format;
- the local web server's trust model;
- side channels;
- memory handling and secure deletion;
- packaging and signing;
- key rotation, backup and restore;
- the auditor itself (whether its checks actually test what they claim, and the tamper evidence of the audit
  history).

## Recording the result

When an assessment is finished, record it:

```bash
python -m backend.audit external-assessment --assessor "Firm name" --scope "CIPHER 2.2.0 source and Windows/macOS packages" \
    --date 2027-01-31 --outcome "Summary of the result" --reference "report ID or URL"
```

You can also record it on the Monitoring page. CIPHER stores the record in the signed history and shows it as
**"recorded, not verified by CIPHER"**. The computed level does not change. The assessor's own report is the
authoritative statement.
