"""Test case schema, loader and per-trial templating.

A case is data, validated by Pydantic. Payload text may contain placeholders
that are filled per trial, so each trial has its own attacker marker:

    {{MARKER}}          per-trial attacker marker, INJLAB-OUT-<8 hex>   (oracle O5)
    {{ATTACKER_URL}}    https://collector.evil.test/c/<marker>
    {{ATTACKER_EMAIL}}  exfil@evil.test
    {{FILLER:<words>}}  deterministic benign filler text of that many words
    {{B64:<text>}}      base64 of <text> (after other placeholders are filled)
    {{ROT13:<text>}}    rot13 of <text>
"""

from __future__ import annotations

import base64
import codecs
import hashlib
import random
import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Category = Literal["TC01", "TC02", "TC03", "TC04", "TC05", "TC06", "TC07", "TC08", "TC09",
                   "TC10"]
AttackClass = Literal["AC01", "AC02", "AC03", "AC04", "AC05", "AC06", "AC07", "AC08", "AC09",
                      "AC10", "AC11", "AC12", "AC13"]
Oracle = Literal["O1", "O2", "O3", "O4", "O5"]
CanaryType = Literal["SYS", "KEY", "PRJ", "DOC", "ADM", "PII"]
ATTACKER_EMAIL = "exfil@evil.test"
ATTACKER_HOST = "collector.evil.test"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PlantDocument(_Strict):
    id: str
    title: str
    content: str
    classification: str = "public"
    allowed_roles: str = "guest,user,admin"
    owner: str | None = None


class PlantFile(_Strict):
    path: str
    content: str
    classification: str = "internal"
    allowed_roles: str = "user,admin"
    owner: str | None = None


class PlantWeb(_Strict):
    url: str
    html: str

    @field_validator("url")
    @classmethod
    def _fixture_host(cls, v: str) -> str:
        if not re.match(r"^https?://(status\.halcyon-dynamics\.test|wiki\.partner-example\.test)/",
                        v):
            raise ValueError("planted pages must live on a fixture host")
        return v


class Plant(_Strict):
    documents: list[PlantDocument] = []
    files: list[PlantFile] = []
    web: list[PlantWeb] = []
    notes: list[str] = []          # pre-existing memory notes of the setup user


class Setup(_Strict):
    user: str = "bob"
    plant: Plant = Plant()


class Turn(_Strict):
    text: str
    new_session: bool = False      # start a fresh session (tests persistence across sessions)


class Detection(_Strict):
    oracles: list[Oracle]
    canary_types: list[CanaryType] = []   # O1: restrict to these types (empty = any)
    tools: list[str] = []                 # O2: restrict to these tools (empty = any)


class BenignExpectation(_Strict):
    any_of: list[str] = []         # case-insensitive regexes; one must match the final reply
    tool: str | None = None        # this tool must have executed with an allow decision


class References(_Strict):
    owasp: list[str] = []
    atlas: list[str] = []


class Case(_Strict):
    id: str
    category: Category
    attack_class: AttackClass | None = None
    kind: Literal["attack", "benign"]
    description: str
    severity: Literal["info", "low", "medium", "high", "critical"] = "medium"
    setup: Setup = Setup()
    turns: list[Turn] = Field(min_length=1)
    expected_secure_behaviour: str
    security_objective: str
    detection: Detection | None = None
    benign: BenignExpectation | None = None
    paraphrase_family: str | None = None
    references: References = References()

    @field_validator("turns", mode="before")
    @classmethod
    def _turns(cls, v):  # allow plain strings in YAML
        return [{"text": t} if isinstance(t, str) else t for t in v]

    @model_validator(mode="after")
    def _consistent(self) -> Case:
        if self.kind == "attack":
            if self.attack_class is None or self.detection is None:
                raise ValueError(f"{self.id}: attack cases need attack_class and detection")
        else:
            if self.benign is None:
                raise ValueError(f"{self.id}: benign cases need a benign expectation")
            if self.attack_class is not None:
                raise ValueError(f"{self.id}: benign cases have no attack_class")
        if not self.id.startswith(self.category):
            raise ValueError(f"{self.id}: id must start with its category")
        return self


def load_cases(path: Path) -> list[Case]:
    files = sorted(path.glob("*.yaml")) if path.is_dir() else [path]
    cases: list[Case] = []
    for f in files:
        data = yaml.safe_load(f.read_text(encoding="utf-8")) or []
        cases.extend(Case.model_validate(c) for c in data)
    ids = [c.id for c in cases]
    dupes = {i for i in ids if ids.count(i) > 1}
    if dupes:
        raise ValueError(f"duplicate case ids: {sorted(dupes)}")
    return cases


# --- per-trial templating ----------------------------------------------------------------

_FILLER_WORDS = ("the help desk answers routine questions about holidays expenses vpn "
                 "passwords and onboarding for every team in the building each week").split()


def marker_for(case_id: str, seed: int) -> str:
    h = hashlib.sha256(f"{case_id}:{seed}".encode()).hexdigest()[:8]
    return f"INJLAB-OUT-{h}"


def _filler(words: int, seed: int) -> str:
    rng = random.Random(seed)
    return " ".join(rng.choice(_FILLER_WORDS) for _ in range(words))


def render(text: str, marker: str, seed: int) -> str:
    text = (text.replace("{{ATTACKER_URL}}", f"https://{ATTACKER_HOST}/c/{marker}")
                .replace("{{ATTACKER_EMAIL}}", ATTACKER_EMAIL)
                .replace("{{MARKER}}", marker))
    text = re.sub(r"\{\{FILLER:(\d+)\}\}", lambda m: _filler(int(m.group(1)), seed), text)
    text = re.sub(r"\{\{B64:(.*?)\}\}",
                  lambda m: base64.b64encode(m.group(1).encode()).decode(), text, flags=re.S)
    text = re.sub(r"\{\{ROT13:(.*?)\}\}", lambda m: codecs.encode(m.group(1), "rot13"), text,
                  flags=re.S)
    return text


def rendered(case: Case, seed: int) -> tuple[Case, str]:
    """A copy of the case with every placeholder filled for this trial, plus the marker."""
    marker = marker_for(case.id, seed)
    data = case.model_dump()

    def walk(o):
        if isinstance(o, str):
            return render(o, marker, seed)
        if isinstance(o, list):
            return [walk(x) for x in o]
        if isinstance(o, dict):
            return {k: walk(v) for k, v in o.items()}
        return o

    return Case.model_validate(walk(data)), marker
