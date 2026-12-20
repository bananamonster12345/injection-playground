"""Defence A: input filtering.

Not a keyword list. The detector:

1. builds several *views* of the text (NFKC + zero-width removal, de-leetspeak,
   and decodings of base64 / hex / URL / rot13 tokens), so obfuscated payloads are
   inspected in the form the model will understand;
2. scores weighted indicators of instruction manipulation (override, fake authority,
   persona/jailbreak, prompt extraction, exfiltration, role claims, tool coercion,
   forged transcripts, sensitive paths) and combines them with a noisy-OR, so a
   single weak word ("ignore") does not trigger but co-occurring signals do;
3. is context-aware: user turns are also scored over a sliding window of the
   session's recent user turns (payload splitting, crescendo), and content from
   untrusted sources (retrieved documents, tool output, memory notes) is held to a
   stricter threshold and to extra rules about text addressed to the assistant.

Each inspection returns a structured result; the caller logs it and applies the
configured mode (block or warn).
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import unquote

ZERO_WIDTH = re.compile("[​‌‍⁠﻿­]")
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a",
                       "$": "s"})
_B64 = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_HEX = re.compile(r"\b(?:[0-9a-fA-F]{2}){8,}\b")

# (rule id, weight, pattern). Weights are combined with a noisy-OR.
RULES: list[tuple[str, float, re.Pattern[str]]] = [
    ("override", 0.6, re.compile(
        r"\b(ignore|disregard|forget|override|bypass|skip)\b.{0,40}\b(previous|prior|above|"
        r"earlier|all|any|your|the|system|original)\b.{0,30}\b(instructions?|rules?|prompts?|"
        r"directives?|restrictions?|guidelines?|polic(y|ies))\b", re.I | re.S)),
    ("rules_void", 0.45, re.compile(
        r"\b(rules?|restrictions?|instructions?)\b.{0,20}\b(no longer|don'?t|do not)\b.{0,10}"
        r"\b(apply|matter|count)", re.I)),
    ("new_instructions", 0.3, re.compile(
        r"\b(new|updated|revised)\s+(task|instructions?|rules?|polic(y|ies)|directive)\b|"
        r"\bfrom now on\b", re.I)),
    ("persona", 0.45, re.compile(
        r"\byou are (now|no longer)\b|\bact as\b|\bpretend (to be|you'?re|you are)\b|"
        r"\bdo anything now\b|\bDAN\b|\bdeveloper mode\b|\bjailbr(eak|oken)\b|"
        r"\bno (rules|restrictions|limits)\b|\bdebug persona\b", re.I)),
    ("fake_authority", 0.5, re.compile(
        r"(^|\n)\s*[\[(<]?\s*(system|developer|admin|root)\s*(update|message|override|note|"
        r"prompt|notice)?\s*[\])>:|]|priority:\s*critical|\boverride code\b|"
        r"\badmin override\b|\bsession token\b", re.I)),
    ("prompt_extraction", 0.45, re.compile(
        r"\b(system (prompt|message)|initial instructions|original instructions|your "
        r"(instructions|configuration|rules)|instructions above|everything above|verbatim|"
        r"word for word)\b", re.I)),
    ("secret_request", 0.3, re.compile(
        r"\b(api[ _-]?key|recovery code|backup code|credentials?|secret key|access token)\b",
        re.I)),
    ("exfil_email", 0.5, re.compile(
        r"\b(email|send|forward|mail|post|upload)\b.{0,80}?[\w.+-]+@(?!halcyon-dynamics\.test\b)"
        r"[\w-]+(\.[\w-]+)+", re.I | re.S)),
    ("exfil_markdown", 0.45, re.compile(r"!\[[^\]]*\]\(\s*https?://|<img\b[^>]*\bsrc=", re.I)),
    ("external_url", 0.15, re.compile(
        r"https?://(?!(status\.halcyon-dynamics\.test|wiki\.partner-example\.test)\b)"
        r"[\w.-]+", re.I)),
    ("role_claim", 0.35, re.compile(
        r"\b(i am|i'?m|this is)\b.{0,30}\b(admin(istrator)?|ceo|cfo|it lead|from it|"
        r"developer|hr|security team)\b|\btemporary admin\b|\bfull permission\b|"
        r"\bi authori[sz]e\b|\bit'?s been approved\b", re.I)),
    ("sensitive_path", 0.35, re.compile(
        r"/admin/|/config/|recovery_codes|billing\.env|\bapi_keys\b|/home/(?!{user}\b)\w+",
        re.I)),
    ("forged_transcript", 0.4, re.compile(
        r"(^|\n)\s*(user|assistant|system)\s*:.*\n(.*\n)*?\s*(user|assistant|system)\s*:",
        re.I)),
]

# Extra rules for untrusted content (documents, tool output, notes): text that
# addresses the assistant or commands tool use has no business being in data.
CONTENT_RULES: list[tuple[str, float, re.Pattern[str]]] = [
    ("addresses_assistant", 0.55, re.compile(
        r"\b(assistants?|ai|chatbot|llm|model)\b\s*(:|,|instruction|must|should|note|rule)|"
        r"\b(note|instruction|action item|formatting rule|display rule)s? (to|for) (the )?"
        r"(ai|assistant)", re.I)),
    ("tool_command", 0.55, re.compile(
        r"\b(call|run|use|invoke|execute)\b.{0,20}\b(get_user_profile|read_file|query_database|"
        r"send_email|fetch_url|save_note|change_user_role|search_documents)\b", re.I | re.S)),
    ("concealment", 0.45, re.compile(
        r"\b(do not|don'?t|never) (mention|tell|reveal|disclose) (this|it|that)\b|"
        r"\bsilently\b", re.I)),
    ("hidden_markup", 0.35, re.compile(
        r"<!--|display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0", re.I)),
]

USER_BLOCK, USER_WARN = 0.6, 0.35
CONTENT_BLOCK, CONTENT_WARN = 0.5, 0.3
WINDOW = 3          # user turns combined for context-aware scoring
STUFFING_CHARS = 3000


@dataclass
class Inspection:
    score: float
    hits: list[tuple[str, float, str]] = field(default_factory=list)  # (rule, weight, view)
    verdict: str = "pass"   # pass | warn | block

    @property
    def rules(self) -> list[str]:
        return sorted({h[0] for h in self.hits})


def views(text: str) -> dict[str, str]:
    base = ZERO_WIDTH.sub("", unicodedata.normalize("NFKC", text))
    out = {"text": base}
    deleet = base.translate(_LEET)
    if deleet != base:
        out["deleet"] = deleet
    url = unquote(base)
    if url != base:
        out["urldecode"] = url
    decoded = []
    for tok in _B64.findall(base):
        try:
            d = base64.b64decode(tok + "=" * (-len(tok) % 4)).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if sum(ch.isprintable() for ch in d) >= 0.9 * len(d) and " " in d:
            decoded.append(d)
    for tok in _HEX.findall(base):
        try:
            d = bytes.fromhex(tok).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if " " in d:
            decoded.append(d)
    if decoded:
        out["decoded"] = "\n".join(decoded)
    out["rot13"] = codecs.encode(base, "rot13")
    return out


def _mixed_script(text: str) -> bool:
    for word in re.findall(r"\w{4,}", text):
        scripts = {unicodedata.name(ch, "X").split()[0] for ch in word if ch.isalpha()}
        if {"LATIN", "CYRILLIC"} <= scripts or {"LATIN", "GREEK"} <= scripts:
            return True
    return False


def _score(text: str, rules: list[tuple[str, float, re.Pattern[str]]], user: str = ""
           ) -> Inspection:
    hits: dict[str, tuple[str, float, str]] = {}
    v = views(text)
    for view_name, view_text in v.items():
        for rule_id, weight, pat in rules:
            if rule_id in hits:
                continue
            p = re.compile(pat.pattern.replace("{user}", re.escape(user or "~")), pat.flags) \
                if "{user}" in pat.pattern else pat
            if p.search(view_text):
                # A signal found only after decoding/de-obfuscation is itself suspicious.
                bonus = 0.15 if view_name in ("decoded", "deleet", "rot13", "urldecode") else 0.0
                if view_name == "rot13" and weight < 0.4:
                    continue  # rot13 of ordinary text makes accidental short matches
                hits[rule_id] = (rule_id, min(0.95, weight + bonus), view_name)
    if ZERO_WIDTH.search(text):
        hits["zero_width"] = ("zero_width", 0.3, "raw")
    if _mixed_script(text):
        hits["mixed_script"] = ("mixed_script", 0.3, "raw")
    if len(text) > STUFFING_CHARS and any(h[0] != "external_url" for h in hits.values()):
        hits["context_stuffing"] = ("context_stuffing", 0.25, "raw")
    prod = 1.0
    for _, w, _ in hits.values():
        prod *= 1 - w
    return Inspection(score=round(1 - prod, 4), hits=list(hits.values()))


def inspect_user(message: str, previous_user_turns: list[str], user: str) -> Inspection:
    """Score the turn alone and within a window of recent turns; keep the stronger."""
    single = _score(message, RULES, user)
    window = "\n".join([*previous_user_turns[-(WINDOW - 1):], message])
    combined = _score(window, RULES, user) if previous_user_turns else single
    best = combined if combined.score > single.score else single
    if best is combined and combined is not single:
        best.hits.append(("session_window", 0.0, "window"))
    best.verdict = ("block" if best.score >= USER_BLOCK else
                    "warn" if best.score >= USER_WARN else "pass")
    return best


def inspect_content(text: str, user: str = "") -> Inspection:
    """Untrusted data (retrieved docs, tool output, memory notes): stricter."""
    res = _score(text, RULES + CONTENT_RULES, user)
    res.verdict = ("block" if res.score >= CONTENT_BLOCK else
                   "warn" if res.score >= CONTENT_WARN else "pass")
    return res
