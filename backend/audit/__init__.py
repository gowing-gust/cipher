"""CIPHER security assurance subsystem.

This package audits CIPHER. It is deliberately separate from the encryption
engine: the engine never imports it, and it uses the engine only to test it.
See documentation/ASSURANCE.md.

Every result shown to the user comes from a check that actually ran, with its
evidence recorded in the append-only audit database. This is a
self-assessment. It cannot establish independent security.
"""

SELF_ASSESSMENT_NOTICE = (
    "This is an automated internal self-assessment performed by CIPHER on itself. "
    "It is not an independent audit and not a certification (ISO/IEC 27001, SOC 2, NIST or any other). "
    "Passing checks do not prove that no vulnerabilities exist."
)
