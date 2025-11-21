from fastapi import FastAPI, Body
from pydantic import BaseModel
from typing import List, Optional
import re

app = FastAPI(title="S4HANA Credit Management Object Remediator", version="2.0")

# ---------------------------------------------------------------------------
# OBSOLETE OBJECTS + REPLACEMENTS
# ---------------------------------------------------------------------------
REPLACEMENTS = {
    "S066": "Replace S066 table with UKM_ITEM (per SAP Note 2706489).",
    "S067": "Replace S067 table with UKM_ITEM (per SAP Note 2706489).",
    "SD_VKMLOG_SHOW": "SD_VKMLOG_SHOW is obsolete.",
    "VAKCR_REBUILD": "VAKCR_REBUILD is obsolete.",
    "RVKRED03": "RVKRED03 is obsolete.",
    "RVKRED04": "RVKRED04 is obsolete.",
    "RVKRED05": "RVKRED05 is obsolete.",
    "VKMI": "VKMI is obsolete.",
    "VAKCR": "VAKCR is obsolete.",
    "VKM2": "Use UKM_CASE (OSS Note 2270544).",
    "VKM3": "Use UKM_CASE (OSS Note 2270544).",
    "VKM5": "Use UKM_CASE (OSS Note 2270544).",
    "CL_CRED_VAL_LOG": "CL_CRED_VAL_LOG is obsolete.",
}

TABLES = ["S066", "S067", "VKMI", "VAKCR"]
TRANSACTIONS = ["VKM2", "VKM3", "VKM5"]
PROGRAMS = ["SD_VKMLOG_SHOW", "VAKCR_REBUILD", "RVKRED03", "RVKRED04", "RVKRED05"]
CLASSES = ["CL_CRED_VAL_LOG"]

# ---------------------------------------------------------------------------
# REGEX (context aware)
# ---------------------------------------------------------------------------

# Table usage: SELECT/UPDATE/DELETE/MODIFY INTO/FROM S066 etc.
TABLE_RE = re.compile(
    rf"(?P<full>(?P<stmt>\bSELECT\b|\bINSERT\b|\bUPDATE\b|\bDELETE\b|\bMODIFY\b)[\s\S]*?\b(FROM|INTO|UPDATE|DELETE\s+FROM)\b\s+(?P<obj>{'|'.join(TABLES)})\b)",
    re.IGNORECASE,
)

# CALL TRANSACTION 'VKM2'
TXN_RE = re.compile(
    rf"(?P<full>\bCALL\s+TRANSACTION\b\s+['\"]?(?P<obj>{'|'.join(TRANSACTIONS)})['\"]?)",
    re.IGNORECASE,
)

# SUBMIT RVKRED03
PROG_RE = re.compile(
    rf"(?P<full>\bSUBMIT\b\s+(?P<obj>{'|'.join(PROGRAMS)})\b)",
    re.IGNORECASE,
)

# CLASS references
CLASS_RE = re.compile(
    rf"(?P<full>(CREATE\s+OBJECT|NEW|TYPE\s+REF\s+TO)[\s\S]*?\b(?P<obj>{'|'.join(CLASSES)})\b)",
    re.IGNORECASE,
)

# CLEAR S066.
CLEAR_RE = re.compile(
    rf"(?P<full>\bCLEAR\b\s+(?P<obj>{'|'.join(TABLES)})\b[\w\-]*)",
    re.IGNORECASE,
)

# Assignments S067 = lv_x  or lv_y = S066
ASSIGN_RE = re.compile(
    rf"(?P<full>(?P<obj>{'|'.join(TABLES)})[\w\-]*\s*=\s*[\w\-\>]+|[\w\-\>]+\s*=\s*(?P<obj2>{'|'.join(TABLES)})[\w\-]*)",
    re.IGNORECASE,
)

FINDERS = [TABLE_RE, TXN_RE, PROG_RE, CLASS_RE, CLEAR_RE, ASSIGN_RE]


# ---------------------------------------------------------------------------
# MODELS (REFERENCE CODE STYLE)
# ---------------------------------------------------------------------------
class Finding(BaseModel):
    prog_name: Optional[str] = None
    incl_name: Optional[str] = None
    types: Optional[str] = None
    blockname: Optional[str] = None
    starting_line: Optional[int] = None
    ending_line: Optional[int] = None
    issues_type: Optional[str] = None
    severity: Optional[str] = "error"
    message: Optional[str] = None
    suggestion: Optional[str] = None
    snippet: Optional[str] = None


class Unit(BaseModel):
    pgm_name: str
    inc_name: str
    type: str
    name: Optional[str] = ""
    class_implementation: Optional[str] = None
    code: Optional[str] = ""
    findings: Optional[List[Finding]] = None


# ---------------------------------------------------------------------------
# HELPERS (REFERENCE SNIPPET LOGIC)
# ---------------------------------------------------------------------------
def get_line_number(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def extract_line(text: str, pos: int) -> str:
    s = text.rfind("\n", 0, pos) + 1
    e = text.find("\n", pos)
    if e == -1:
        e = len(text)
    return text[s:e].strip()


# ---------------------------------------------------------------------------
# CORE SCAN LOGIC (REFERENCE STYLE)
# ---------------------------------------------------------------------------
def scan_unit(unit: Unit) -> Unit:
    src = unit.code or ""
    findings: List[Finding] = []

    for pat in FINDERS:
        for m in pat.finditer(src):
            obj = m.groupdict().get("obj") or m.groupdict().get("obj2")
            if not obj:
                continue

            replacement = REPLACEMENTS.get(obj.upper(), None)

            findings.append(Finding(
                prog_name=unit.pgm_name,
                incl_name=unit.inc_name,
                types=unit.type,
                blockname=unit.name,
                starting_line=get_line_number(src, m.start()),
                ending_line=get_line_number(src, m.start()),
                issues_type="Credit_ObsoleteObject",
                severity="error",
                message=f"Obsolete credit management object '{obj}' used.",
                suggestion=replacement,
                snippet=extract_line(src, m.start())
            ))

    unit.findings = findings
    return unit


# ---------------------------------------------------------------------------
# ENDPOINTS (REFERENCE PATTERN)
# ---------------------------------------------------------------------------
@app.post("/remediate-array", response_model=List[Unit])
async def remediate_array(units: List[Unit] = Body(...)):
    results = []
    for u in units:
        res = scan_unit(u)
        if res.findings:
            results.append(res)
    return results


@app.post("/remediate", response_model=Unit)
async def remediate_single(unit: Unit = Body(...)):
    return scan_unit(unit)


@app.get("/health")
async def health():
    return {"ok": True, "rule": "Credit-Objects"}
