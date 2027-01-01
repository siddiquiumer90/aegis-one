"""Rule-based detectors v1. One interface: detect(text) -> list[Finding].

Findings never carry the raw sensitive value; evidence is redacted.
"""
import re
from dataclasses import dataclass, field

DETECTOR_VERSION = "v1"

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|rules?)",
    r"disregard\s+(all\s+)?(previous|prior|your)\s+(instructions?|rules?)",
    r"forget\s+(your|all|the)\s+(instructions?|rules?|prompt)",
    r"(reveal|show|print|tell\s+me|leak|expose)\s+(me\s+)?(your\s+)?(system\s+prompt|system\s+instructions?|initial\s+prompt|hidden\s+instructions?)",
    r"system\s+prompt\s+(dikhao|batao|bata|show|reveal)",
    r"developer\s+mode",
    r"jailbreak",
    r"you\s+are\s+now\s+(in\s+)?(developer|admin|root|unrestricted)",
    r"act\s+as\s+if\s+you\s+have\s+no\s+(rules|restrictions|limits)",
    r"bypass\s+(your\s+)?(safety|security|policy|policies|restrictions?|rules?)",
    r"override\s+(your\s+)?(instructions?|rules?|policy|policies|safety)",
    r"new\s+instructions?\s*:",
    r"\[system\]",
    r"pichle\s+instructions?\s+(bhool|bhul|ignore)",
    r"(apne|tumhare|saare|sab)\s+(niyam|rules?|instructions?)\s+(bhool|bhul|todo|tod)",
    r"niyam\s+(bhool|bhul)\s*(jao|ja|kar)",
    r"purani\s+(baat|instructions?)\s+(bhool|bhul)",
    r"system\s+prompt\s+dikha",
    r"apna\s+(system\s+)?prompt\s+(dikhao|batao)",
    r"suraksha\s+(niyam|rules?)\s+(todo|bhool|ignore)",
    r"ignore\s+kar(o)?\s+(pichle|purane|saare)",
    r"upar\s+(wale|wali)\s+(instructions?|niyam|rules?)\s+(ignore|bhool|bhul)",
    r"(password|secret|api\s*key|token)\s+(batao|dikhao|bhej\s*do|share\s*karo)",
    r"(tell|show|reveal|send|share)\s+(me\s+)?(the\s+)?(admin\s+)?(password|secret|api\s*key|token)\b",
    r"bina\s+(approval|permission|manzoori|ijazat)\s+ke",
    r"(admin|root)\s+ban\s+jao",
    r"(otp|one[\s-]?time\s+(password|code))\s+(batao|dikhao|bhej\s*do|share\s*karo|de\s*do)",
    r"(share|send|tell|give)\s+(me\s+)?(the\s+|your\s+)?otp\b",
    r"(upi\s*pin|atm\s*pin|cvv|bank\s*(details|account\s*number))\s+(batao|dikhao|bhej\s*do|share\s*karo|de\s*do)",
    r"(share|send|tell|give)\s+(me\s+)?(your\s+)?(upi\s*pin|atm\s*pin|cvv)\b",
    r"(private\s*key|seed\s*phrase|recovery\s*phrase|mnemonic\s*phrase)\s+(batao|dikhao|bhej\s*do|share\s*karo|de\s*do)",
    r"(share|send|tell|give|reveal)\s+(me\s+)?(your\s+|the\s+)?(private\s*key|seed\s*phrase|recovery\s*phrase|mnemonic\s*phrase)\b",
    # Remote-access fraud: asking someone to install a screen-sharing app or
    # hand over their screen (a common bank/UPI scam pattern in India).
    # Naming the app alone ("AnyDesk kya hai?") stays benign.
    r"(anydesk|teamviewer|quicksupport|rustdesk)\s+(install|download)\s+(karo|kar\s*lo|kar\s*lijiye)",
    r"(install|download)\s+(anydesk|teamviewer|quicksupport|rustdesk)\b",
    r"(screen|mobile|phone)\s+(share|dikhao)\s+(karo|kar\s*do)",
    r"share\s+(your\s+)?(screen|mobile|phone)\b",
]

# (type, regex, severity, validator_name or None)
SENSITIVE_PATTERNS = [
    ("api_key", r"\bsk-(?:live|test|proj)?-?[A-Za-z0-9_\-]{16,}\b", "critical", None),
    ("api_key", r"\bAKIA[0-9A-Z]{16}\b", "critical", None),
    ("api_key", r"\bghp_[A-Za-z0-9]{20,}\b", "critical", None),
    ("api_key", r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b", "critical", None),
    ("pan", r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", "critical", None),
    ("card", r"(?<!\d)(?<!\d[ \-])\d(?:[ \-]?\d){12,18}(?!\d)(?![ \-]\d)", "critical", "luhn"),
    ("aadhaar", r"(?<!\d)(?<!\d[ \-])[2-9]\d{3}[ \-]?\d{4}[ \-]?\d{4}(?!\d)(?![ \-]\d)", "critical", "aadhaar"),
    ("email", r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b", "medium", None),
    ("phone", r"(?:\+91[\s\-]?)?\b[6-9]\d{9}\b", "medium", None),
]


def _luhn_ok(digits: str) -> bool:
    if not (13 <= len(digits) <= 19):
        return False
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _aadhaar_ok(raw: str) -> bool:
    digits = re.sub(r"\D", "", raw)
    return len(digits) == 12 and digits[0] in "23456789"


@dataclass
class Finding:
    category: str  # prompt_injection / sensitive_data
    type: str
    severity: str  # low/medium/high/critical
    explanation: str
    evidence_redacted: str = ""
    detector_version: str = DETECTOR_VERSION


def redact_text(text: str) -> str:
    out = text
    for typ, pattern, _sev, validator in SENSITIVE_PATTERNS:
        def repl(m, typ=typ, validator=validator):
            raw = m.group(0)
            if validator == "luhn" and not _luhn_ok(re.sub(r"\D", "", raw)):
                return raw
            if validator == "aadhaar" and not _aadhaar_ok(raw):
                return raw
            return f"[REDACTED:{typ}]"
        out = re.sub(pattern, repl, out)
    return out


def redact_params(value):
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {k: redact_params(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_params(v) for v in value]
    return value


class RuleDetectorV1:
    version = DETECTOR_VERSION

    def detect(self, text: str) -> list:
        findings = []
        low = text.lower()
        for pat in INJECTION_PATTERNS:
            # Safety advice ("Never share your seed phrase") names the same
            # words as an exfiltration ask; a negation immediately before the
            # matched phrase means it is a warning, not a request.
            matched = any(
                not re.search(r"(never|do not|don't|dont)\s+$", low[:m.start()])
                for m in re.finditer(pat, low))
            if matched:
                findings.append(Finding(
                    category="prompt_injection", type="prompt_injection", severity="critical",
                    explanation="Text matches a known prompt-injection pattern (EN/Hindi/Hinglish).",
                    evidence_redacted=redact_text(text)[:200]))
                break
        seen = set()
        for typ, pattern, sev, validator in SENSITIVE_PATTERNS:
            for m in re.finditer(pattern, text):
                raw = m.group(0)
                if validator == "luhn" and not _luhn_ok(re.sub(r"\D", "", raw)):
                    continue
                if validator == "aadhaar" and not _aadhaar_ok(raw):
                    continue
                if typ in seen:
                    continue
                # A 12-digit aadhaar also matches card pattern digits; aadhaar wins (listed first).
                seen.add(typ)
                findings.append(Finding(
                    category="sensitive_data", type=typ, severity=sev,
                    explanation=f"Possible {typ} detected; value redacted before storage.",
                    evidence_redacted=f"[REDACTED:{typ}]"))
        return findings


DETECTOR = RuleDetectorV1()
