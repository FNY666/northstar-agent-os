// YARA prescreen for malware samples (Hex, absorbed from sandbox round 1).
// Self-written 2026-12-10 in the InstaBox sandbox; verified there:
// EICAR standard test file hit eicar_test, a clean file hit nothing.
// INetSim fake-network check is the companion step (see
// work/reports/sandbox-high-risk-round1.md). Only the standard EICAR test
// string and generic suspicious-shell patterns — no wild samples.

rule eicar_test {
    strings:
        $e = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    condition:
        $e
}

rule suspicious_sh {
    strings:
        $a = "nc -e"
        $b = "bash -i"
    condition:
        any of them
}
