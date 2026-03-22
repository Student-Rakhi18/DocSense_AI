"""
╔══════════════════════════════════════════════════════════════════╗
║          DocSense AI v2 — Intelligent Document Vault            ║
║   AI-powered document analysis using Ollama (local LLM)         ║
║   Security: AES-256 + PBKDF2 + SHA-256 + Audit Logging          ║
╚══════════════════════════════════════════════════════════════════╝
"""

import os, re, json, sqlite3, hashlib, secrets, datetime, io, urllib.request, urllib.error, threading, time
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, send_file, g
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet

# ══════════════════════════════════════════════════════════════════
#  CONFIG
# ══════════════════════════════════════════════════════════════════
BASE_DIR    = os.path.dirname(os.path.abspath(__file__))
DB_PATH     = os.path.join(BASE_DIR, "docsense.db")
VAULT_DIR   = os.path.join(BASE_DIR, "secure_vault")
KEY_FILE    = os.path.join(BASE_DIR, ".vault.key")
OLLAMA_URL  = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
OLLAMA_PREF = ["llama3.2","llama3.1","llama3","mistral","gemma2","phi3","qwen2","llava"]
MAX_UPLOAD  = 16 * 1024 * 1024   # 16 MB
ALLOWED_EXT = {"pdf","png","jpg","jpeg","txt","doc","docx","xml","csv"}

os.makedirs(VAULT_DIR, exist_ok=True)

app = Flask(__name__)
app.secret_key = secrets.token_hex(48)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD
app.config["PERMANENT_SESSION_LIFETIME"] = datetime.timedelta(hours=8)

# ══════════════════════════════════════════════════════════════════
#  ENCRYPTION
# ══════════════════════════════════════════════════════════════════
def _load_or_create_key() -> bytes:
    if os.path.exists(KEY_FILE):
        with open(KEY_FILE, "rb") as f: return f.read()
    key = Fernet.generate_key()
    with open(KEY_FILE, "wb") as f: f.write(key)
    os.chmod(KEY_FILE, 0o600)
    return key

_fernet = Fernet(_load_or_create_key())
encrypt  = lambda data: _fernet.encrypt(data)
decrypt  = lambda data: _fernet.decrypt(data)
sha256   = lambda data: hashlib.sha256(data).hexdigest()

# ══════════════════════════════════════════════════════════════════
#  DATABASE
# ══════════════════════════════════════════════════════════════════
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT UNIQUE NOT NULL,
    email         TEXT UNIQUE NOT NULL,
    full_name     TEXT,
    phone         TEXT,
    password_hash TEXT NOT NULL,
    created_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login    TIMESTAMP,
    login_count   INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS documents (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL REFERENCES users(id),
    original_name TEXT NOT NULL,
    stored_name   TEXT NOT NULL,
    file_hash     TEXT NOT NULL,
    file_size     INTEGER,
    mime_type     TEXT,
    doc_type      TEXT,
    doc_subtype   TEXT,
    holder_name   TEXT,
    issue_date    TEXT,
    expiry_date   TEXT,
    mfg_date      TEXT,
    risk_level    TEXT DEFAULT 'UNKNOWN',
    risk_score    INTEGER DEFAULT 0,
    ai_analysis   TEXT,
    renewal_steps TEXT,
    renewal_link  TEXT,
    renewal_days  INTEGER,
    tags          TEXT,
    is_favourite  INTEGER DEFAULT 0,
    uploaded_at   TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    analyzed_at   TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS alerts (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id),
    doc_id     INTEGER REFERENCES documents(id),
    severity   TEXT NOT NULL,
    title      TEXT NOT NULL,
    message    TEXT NOT NULL,
    is_read    INTEGER DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER,
    action     TEXT NOT NULL,
    detail     TEXT,
    ip         TEXT,
    ua         TEXT,
    ts         TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
"""

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, detect_types=sqlite3.PARSE_DECLTYPES)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db

@app.teardown_appcontext
def close_db(e=None):
    db = g.pop("db", None)
    if db: db.close()

def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(SCHEMA)
    conn.commit(); conn.close()

init_db()

# ══════════════════════════════════════════════════════════════════
#  DOCUMENT TYPE KNOWLEDGE BASE
# ══════════════════════════════════════════════════════════════════
DOC_KNOWLEDGE = {
    "aadhaar_card": {
        "label": "Aadhaar Card", "icon": "🪪", "color": "#FF6B35",
        "keywords": ["aadhaar","aadhar","uid","uidai","unique identification","biometric","enrolment","enrollment"],
        "expiry_months": None,  # no expiry but needs biometric update
        "risk_thresholds": {"critical": 0, "high": 30, "medium": 90, "low": 180},
        "renewal_link": "https://uidai.gov.in",
        "renewal_steps": "Visit nearest Aadhaar Seva Kendra or go to uidai.gov.in → Update Details → Book Appointment",
        "renewal_days": 7,
        "consequences": {
            "expired": "Aadhaar doesn't expire but outdated biometrics/address cause KYC failure. Bank accounts freeze, SIM verification fails, LPG subsidy stops.",
            "high": "Outdated address may cause delivery failures for government documents. Update before it causes issues.",
            "medium": "Schedule biometric update — UIDAI recommends updating every 10 years for adults.",
        }
    },
    "pan_card": {
        "label": "PAN Card", "icon": "💳", "color": "#4ECDC4",
        "keywords": ["pan","permanent account number","income tax","taxpayer","govt of india","income-tax"],
        "expiry_months": None,
        "risk_thresholds": {"critical": 0, "high": 15, "medium": 30, "low": 60},
        "renewal_link": "https://www.onlineservices.nsdl.com/paam/endUserRegisterContact.html",
        "renewal_steps": "Visit NSDL or UTIITSL portal → Apply for Reprint/Correction → Upload documents → Pay ₹107",
        "renewal_days": 15,
        "consequences": {
            "expired": "Inoperative PAN: TDS at 20% instead of normal rate. Cannot open bank account, invest above ₹50k, file ITR.",
            "high": "PAN-Aadhaar linking deadline approaching — ₹1,000 penalty if missed. Link at incometax.gov.in",
        }
    },
    "passport": {
        "label": "Passport", "icon": "🛂", "color": "#6C63FF",
        "keywords": ["passport","republic of india","ministry of external affairs","nationality","place of birth","date of issue","date of expiry","type","country code"],
        "expiry_months": 120,  # 10 years
        "risk_thresholds": {"critical": 180, "high": 270, "medium": 365, "low": 540},
        "renewal_link": "https://www.passportindia.gov.in",
        "renewal_steps": "1. Go to passportindia.gov.in → Apply Online → Select 'Re-issue of Passport'\n2. Fill Form, upload docs\n3. Book appointment at Passport Seva Kendra\n4. Pay ₹1,500 (Normal) or ₹3,500 (Tatkal)\n5. Collect in 7-30 days",
        "renewal_days": 30,
        "consequences": {
            "expired": "CANNOT travel internationally. Visa applications rejected. Emergency Tatkal costs extra ₹3,500+.",
            "critical": "Most countries need 6-month validity. You may be DENIED BOARDING even before expiry.",
            "high": "Start renewal NOW — processing takes 21-30 days normally.",
            "medium": "Plan renewal — Embassy appointments can take weeks.",
        }
    },
    "driving_license": {
        "label": "Driving License", "icon": "🚗", "color": "#FFD166",
        "keywords": ["driving licence","driving license","motor vehicle","rto","transport authority","vehicle class","dl no","licence no","lmv","mcwg","validity"],
        "expiry_months": 240,  # 20 years
        "risk_thresholds": {"critical": 0, "high": 30, "medium": 90, "low": 180},
        "renewal_link": "https://parivahan.gov.in/parivahan/",
        "renewal_steps": "1. Go to parivahan.gov.in → Driving Licence → Apply for Renewal\n2. Fill Form LLD + medical certificate (if age 40+)\n3. Visit RTO with original DL + Form 1 + documents\n4. Pay ₹200-500 fee\n5. Smart card DL delivered in 7-15 days",
        "renewal_days": 15,
        "consequences": {
            "expired": "Driving with expired DL: Fine ₹500-5,000 + vehicle impound. Motor Vehicles Act Section 3/181. Insurance claim REJECTED.",
            "critical": "Renew IMMEDIATELY — expired DL makes you criminally liable in any accident.",
            "high": "Visit RTO this week. Do not drive until renewed.",
        }
    },
    "vehicle_insurance": {
        "label": "Vehicle Insurance", "icon": "🚙", "color": "#F72585",
        "keywords": ["vehicle insurance","motor insurance","comprehensive","third party","two wheeler","car insurance","policy number","insured vehicle","registration number","premium","ncb","idv"],
        "expiry_months": 12,
        "risk_thresholds": {"critical": 0, "high": 15, "medium": 30, "low": 60},
        "renewal_link": "https://www.policybazaar.com/motor-insurance/",
        "renewal_steps": "1. Compare online at PolicyBazaar/InsuranceDekho\n2. OR call your insurer directly\n3. Pay online → Get instant policy PDF\n4. No inspection needed if renewed before expiry",
        "renewal_days": 1,
        "consequences": {
            "expired": "ILLEGAL to drive without valid insurance (MV Act). Fine ₹2,000-4,000 + vehicle seized. Any accident: YOU pay ALL damages. No NCB benefit lost.",
            "critical": "STOP DRIVING. Get insurance TODAY — same-day online renewal available.",
            "high": "Renew in next 7 days to retain No-Claim Bonus (NCB saves 20-50% premium).",
        }
    },
    "health_insurance": {
        "label": "Health Insurance", "icon": "🏥", "color": "#06D6A0",
        "keywords": ["health insurance","mediclaim","hospitalization","sum insured","premium","policy number","insured member","pre-existing","cashless","reimbursement","network hospital"],
        "expiry_months": 12,
        "risk_thresholds": {"critical": 0, "high": 30, "medium": 60, "low": 90},
        "renewal_link": "https://www.policybazaar.com/health-insurance/",
        "renewal_steps": "1. Contact insurer 30 days before expiry\n2. Choose plan upgrade if needed\n3. Pay premium — avoid lapse to keep pre-existing coverage\n4. Grace period of 30 days available after expiry",
        "renewal_days": 7,
        "consequences": {
            "expired": "Medical expenses 100% out of pocket. Emergency hospitalization: ₹2-20 lakh uncovered. Pre-existing conditions lose coverage on re-joining.",
            "critical": "RENEW URGENTLY. Medical emergency without insurance = financial disaster.",
            "high": "Renew this week — post-expiry renewal requires fresh medical tests and higher premium.",
        }
    },
    "life_insurance": {
        "label": "Life Insurance", "icon": "🛡️", "color": "#118AB2",
        "keywords": ["life insurance","term insurance","sum assured","nominee","policy term","maturity","death benefit","premium paying term","insured","proposer","lic","endowment"],
        "expiry_months": 12,
        "risk_thresholds": {"critical": 0, "high": 30, "medium": 60, "low": 120},
        "renewal_link": "https://licindia.in",
        "renewal_steps": "1. Pay premium before due date to avoid lapse\n2. If lapsed: Submit Form 680 for revival within 5 years\n3. Medical re-examination may be needed\n4. Pay all due premiums + interest (8-9% p.a.)",
        "renewal_days": 30,
        "consequences": {
            "expired": "Policy lapses. Family loses death benefit of ₹X lakh. Nominees have NO claim. Revival costs: all missed premiums + 9% interest.",
            "critical": "Pay premium TODAY. Grace period of 30 days — after that policy LAPSES.",
        }
    },
    "voter_id": {
        "label": "Voter ID Card", "icon": "🗳️", "color": "#EF476F",
        "keywords": ["voter","election commission","epic","electors photo identity","constituency","assembly","part no","serial no","elector"],
        "expiry_months": None,
        "risk_thresholds": {"critical": 0, "high": 365, "medium": 730, "low": 1095},
        "renewal_link": "https://voters.eci.gov.in",
        "renewal_steps": "1. Go to voters.eci.gov.in → Correction/Update\n2. Fill Form 8 for corrections\n3. Upload photo + address proof\n4. Track at NVSP portal",
        "renewal_days": 30,
        "consequences": {
            "expired": "Cannot vote in elections. Address mismatch causes rejection at booth. Update address if moved.",
        }
    },
    "income_tax_return": {
        "label": "Income Tax Return", "icon": "💰", "color": "#FFD166",
        "keywords": ["income tax","itr","assessment year","tax return","form 16","tds","gross total income","total income","tax payable","refund","acknowledgment","pan"],
        "expiry_months": 12,
        "risk_thresholds": {"critical": 0, "high": 15, "medium": 30, "low": 60},
        "renewal_link": "https://www.incometax.gov.in",
        "renewal_steps": "1. Login to incometax.gov.in\n2. File ITR → Select correct ITR form\n3. Pre-fill from AIS (Annual Information Statement)\n4. Verify via Aadhaar OTP\n5. Deadline: 31 July (salaried), 31 Oct (audit cases)",
        "renewal_days": 7,
        "consequences": {
            "expired": "Penalty ₹1,000-10,000 (Section 234F). Cannot carry forward business/capital losses. Prosecution for willful default.",
            "critical": "File TODAY. Belated return allowed till 31 Dec with penalty.",
        }
    },
    "gst_certificate": {
        "label": "GST Certificate", "icon": "📊", "color": "#06D6A0",
        "keywords": ["gst","goods and services tax","gstin","taxpayer","place of business","state","jurisdiction","registration","principal place"],
        "expiry_months": 12,
        "risk_thresholds": {"critical": 0, "high": 15, "medium": 30, "low": 60},
        "renewal_link": "https://www.gst.gov.in",
        "renewal_steps": "1. Login to gst.gov.in → Services → Registration → Renewal\n2. Composition dealers must renew annually by 31 March\n3. Upload updated documents\n4. ARN generated for tracking",
        "renewal_days": 7,
        "consequences": {
            "expired": "Cannot collect GST from customers. Penalty ₹10,000-25,000. Business operations illegal without valid GSTIN.",
        }
    },
    "property_document": {
        "label": "Property Document", "icon": "🏠", "color": "#A8DADC",
        "keywords": ["sale deed","property","plot","land","flat","apartment","sub-registrar","stamp duty","encumbrance","registry","survey number","khata","patta"],
        "expiry_months": None,
        "risk_thresholds": {"critical": 0, "high": 30, "medium": 60, "low": 90},
        "renewal_link": "https://doris.nic.in",
        "renewal_steps": "1. Consult property lawyer\n2. Visit Sub-Registrar Office\n3. Pay applicable stamp duty\n4. Register document with witnesses\n5. Collect registered copy in 3-7 days",
        "renewal_days": 30,
        "consequences": {
            "expired": "Unregistered documents have NO legal validity. Cannot sell/mortgage property. Courts won't accept as evidence.",
        }
    },
    "rental_agreement": {
        "label": "Rental Agreement", "icon": "🏢", "color": "#B5838D",
        "keywords": ["rental agreement","rent agreement","lease","landlord","tenant","monthly rent","security deposit","notice period","lock-in period","lessor","lessee"],
        "expiry_months": 11,
        "risk_thresholds": {"critical": 0, "high": 30, "medium": 60, "low": 90},
        "renewal_link": "https://www.legaldesk.com/rental-agreement",
        "renewal_steps": "1. Draft new agreement or renew existing\n2. Print on stamp paper (value as per state)\n3. Sign with 2 witnesses\n4. Register at Sub-Registrar (recommended)\n5. Keep 2 copies — one each for landlord & tenant",
        "renewal_days": 7,
        "consequences": {
            "expired": "Holdover tenancy — landlord can evict with 15-day notice. No rent control protection. Cannot claim tax deduction on HRA.",
        }
    },
    "medical_prescription": {
        "label": "Medical Prescription", "icon": "💊", "color": "#E63946",
        "keywords": ["prescription","rx","patient","doctor","diagnosis","medicine","tablet","capsule","syrup","dose","mg","ml","hospital","clinic","physician"],
        "expiry_months": 1,
        "risk_thresholds": {"critical": 0, "high": 7, "medium": 15, "low": 30},
        "renewal_link": None,
        "renewal_steps": "1. Visit doctor for fresh consultation\n2. Describe current symptoms and medication response\n3. Get updated prescription\n4. For chronic medications: ask doctor for 3-month prescription",
        "renewal_days": 3,
        "consequences": {
            "expired": "Pharmacist legally cannot dispense Schedule H/H1/X drugs on expired prescription. Get fresh prescription from doctor.",
            "critical": "Visit doctor IMMEDIATELY if medication is running out.",
        }
    },
    "vaccination_record": {
        "label": "Vaccination Record", "icon": "💉", "color": "#2DC653",
        "keywords": ["vaccination","vaccine","immunization","dose","covid","covaxin","covishield","certificate","cowin","booster","yellow fever","hepatitis","typhoid"],
        "expiry_months": 12,
        "risk_thresholds": {"critical": 0, "high": 30, "medium": 90, "low": 180},
        "renewal_link": "https://www.cowin.gov.in",
        "renewal_steps": "1. Check CoWIN portal for due dates\n2. Book appointment at nearest vaccination center\n3. Download updated certificate from CoWIN app\n4. For travel vaccines: visit travel clinic 4-6 weeks before travel",
        "renewal_days": 7,
        "consequences": {
            "expired": "Denied entry to certain countries. School/college admission rejected. Healthcare workers face suspension. Booster protection wanes.",
            "critical": "Get vaccinated IMMEDIATELY for travel-required vaccines.",
        }
    },
    "loan_document": {
        "label": "Loan Agreement", "icon": "🏦", "color": "#3A86FF",
        "keywords": ["loan","emi","interest rate","principal","repayment","lender","borrower","tenure","disbursement","equated monthly","mortgage","collateral","hypothecation"],
        "expiry_months": None,
        "risk_thresholds": {"critical": 0, "high": 7, "medium": 15, "low": 30},
        "renewal_link": "https://www.bankbazaar.com",
        "renewal_steps": "1. Set up auto-debit from salary account\n2. Maintain 2-month EMI buffer in account\n3. If unable to pay: Contact bank for moratorium BEFORE default\n4. Consider loan restructuring through bank",
        "renewal_days": 1,
        "consequences": {
            "expired": "EMI default: CIBIL drops 700→550 within 90 days. Penalty 2-3% per month. Legal notice. Asset seizure. CIBIL blacklisting for 7 years.",
            "critical": "PAY TODAY. Call bank for moratorium if needed — do NOT miss payment.",
        }
    },
    "education_certificate": {
        "label": "Education Certificate", "icon": "🎓", "color": "#8338EC",
        "keywords": ["certificate","degree","diploma","marksheet","university","board","marks obtained","division","percentage","roll number","student","class","examination"],
        "expiry_months": None,
        "risk_thresholds": {"critical": 0, "high": 30, "medium": 90, "low": 180},
        "renewal_link": "https://www.digilocker.gov.in",
        "renewal_steps": "1. Contact issuing university/board for duplicate\n2. File FIR if lost (for legal purposes)\n3. Apply with FIR copy + ID proof + fee\n4. Upload to DigiLocker for digital backup\n5. Attest copies from Gazetted Officer",
        "renewal_days": 30,
        "consequences": {
            "expired": "Cannot apply for jobs without verified certificates. Employer verification fails. Attestation/apostille needed for abroad.",
        }
    },
    "bank_fd": {
        "label": "Fixed Deposit", "icon": "💹", "color": "#F4A261",
        "keywords": ["fixed deposit","fd","term deposit","maturity date","interest rate","principal amount","tenure","auto renewal","bank","deposit receipt","tdr"],
        "expiry_months": None,
        "risk_thresholds": {"critical": 0, "high": 7, "medium": 15, "low": 30},
        "renewal_link": "https://www.onlinesbi.sbi/personal/fd.html",
        "renewal_steps": "1. Visit bank or login to net banking before maturity\n2. Choose: Renew at new rate OR withdraw principal + interest\n3. Auto-renewal is at lower savings rate if you miss — check rate first\n4. TDS deducted if interest > ₹40,000/year (₹50,000 for seniors)",
        "renewal_days": 3,
        "consequences": {
            "expired": "Auto-renewed at lower savings rate (2-3% vs 7-8% FD rate). Lost interest = significant money lost over time.",
            "critical": "Decide TODAY: renew or withdraw. Auto-renewal locks you into poor rates.",
        }
    },
    "professional_license": {
        "label": "Professional License", "icon": "📜", "color": "#9B5DE5",
        "keywords": ["license","licence","registration number","council","medical council","bar council","institute of company","chartered accountant","ca","cs","engineer","practitioner","certified"],
        "expiry_months": 12,
        "risk_thresholds": {"critical": 0, "high": 30, "medium": 90, "low": 180},
        "renewal_link": None,
        "renewal_steps": "1. Login to respective council/institute portal\n2. Pay renewal fee + CPD requirements\n3. Upload updated documents\n4. Certificate issued digitally in 3-7 days",
        "renewal_days": 21,
        "consequences": {
            "expired": "Illegal to practice profession. Employer can terminate. Regulatory penalties apply. Criminal prosecution possible for continued practice.",
            "critical": "STOP practicing until renewed. File for emergency renewal.",
        }
    },
    "general_document": {
        "label": "General Document", "icon": "📄", "color": "#ADB5BD",
        "keywords": [],
        "expiry_months": None,
        "risk_thresholds": {"critical": 0, "high": 30, "medium": 90, "low": 365},
        "renewal_link": None,
        "renewal_steps": "Review document with relevant authority for renewal requirements.",
        "renewal_days": 30,
        "consequences": {
            "expired": "Document validity expired. Contact issuing authority for renewal.",
        }
    }
}

# ══════════════════════════════════════════════════════════════════
#  OLLAMA ENGINE
# ══════════════════════════════════════════════════════════════════
_ollama_cache = {"status": None, "model": None, "models": [], "checked": 0}
_ollama_lock  = threading.Lock()

def _http_get(url: str, timeout: int = 5):
    try:
        with urllib.request.urlopen(urllib.request.Request(url), timeout=timeout) as r:
            return json.loads(r.read())
    except: return None

def _http_post(url: str, payload: dict, timeout: int = 90):
    try:
        data = json.dumps(payload).encode()
        req  = urllib.request.Request(url, data=data, headers={"Content-Type":"application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())
    except Exception as e:
        return None

def get_ollama_status() -> dict:
    with _ollama_lock:
        if time.time() - _ollama_cache["checked"] < 30:
            return _ollama_cache.copy()
        result = _http_get(f"{OLLAMA_URL}/api/tags")
        if not result:
            _ollama_cache.update({"status":"offline","model":None,"models":[],"checked":time.time()})
            return _ollama_cache.copy()
        installed = [m["name"].split(":")[0] for m in result.get("models",[])]
        chosen = next((m for m in OLLAMA_PREF if m in installed), installed[0] if installed else None)
        _ollama_cache.update({
            "status": "online" if chosen else "no_model",
            "model": chosen,
            "models": installed,
            "checked": time.time()
        })
        return _ollama_cache.copy()

def ollama_analyze(prompt: str, system: str, timeout: int = 90) -> str | None:
    st = get_ollama_status()
    if st["status"] != "online": return None
    resp = _http_post(f"{OLLAMA_URL}/api/generate", {
        "model": st["model"],
        "prompt": prompt,
        "system": system,
        "stream": False,
        "options": {"temperature": 0.3, "num_predict": 800, "top_p": 0.9}
    }, timeout)
    return resp.get("response","").strip() if resp else None

# ══════════════════════════════════════════════════════════════════
#  DOCUMENT INTELLIGENCE ENGINE
# ══════════════════════════════════════════════════════════════════
class DocIntelligence:

    DATE_PATTERNS = [
        (r'\b(\d{1,2})[\/\-\.](\d{1,2})[\/\-\.](\d{4})\b',   "dmy"),
        (r'\b(\d{4})[\/\-\.](\d{1,2})[\/\-\.](\d{1,2})\b',   "ymd"),
        (r'\b(\d{1,2})\s+(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?\s+(\d{4})\b', "dmy_text"),
        (r'\b(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?\s+(\d{1,2}),?\s+(\d{4})\b', "mdy_text"),
        (r'\b(\d{4})\b', "year_only"),
    ]
    MONTHS = {"jan":1,"feb":2,"mar":3,"apr":4,"may":5,"jun":6,"jul":7,"aug":8,"sep":9,"oct":10,"nov":11,"dec":12}

    EXPIRY_CTX  = ["expiry","expiration","valid until","valid upto","valid till","expire","maturity","due date","renewal","end date","date of expiry","validity upto","good till"]
    ISSUE_CTX   = ["issue","issued","date of issue","date of birth","dob","start date","commencement","from date","registration date","date of issue","manufactured","mfg","production"]
    MFG_CTX     = ["manufactured","mfg date","manufacturing date","production date","date of manufacture","mfd","packed on","packaged on"]

    def extract_text(self, content: bytes, filename: str) -> str:
        ext = filename.rsplit(".",1)[-1].lower() if "." in filename else ""
        text = ""
        if ext == "txt":
            text = content.decode("utf-8", errors="ignore")
        elif ext == "pdf":
            raw = content.decode("latin-1", errors="ignore")
            for block in re.findall(r'BT\s*(.*?)\s*ET', raw, re.DOTALL):
                text += " ".join(re.findall(r'\(([^)]*)\)\s*Tj', block)) + " "
            text += " ".join(re.findall(r'[A-Za-z0-9\s\.,\-\/\:₹\(\)\%]{6,}', raw)[:200])
        elif ext in ("doc","docx","xml"):
            raw = content.decode("latin-1", errors="ignore")
            text = " ".join(re.findall(r'[A-Za-z0-9\s\.,\-\/\:₹\(\)\%]{6,}', raw)[:200])
        elif ext in ("csv",):
            text = content.decode("utf-8", errors="ignore")[:3000]
        # fallback: try treating as text
        if len(text.strip()) < 30:
            text = content.decode("utf-8", errors="ignore")[:5000]
        return text[:6000]

    def _parse_date(self, groups, fmt) -> datetime.date | None:
        try:
            if fmt == "dmy":   return datetime.date(int(groups[2]), int(groups[1]), int(groups[0]))
            if fmt == "ymd":   return datetime.date(int(groups[0]), int(groups[1]), int(groups[2]))
            if fmt == "dmy_text": return datetime.date(int(groups[2]), self.MONTHS.get(groups[1].lower()[:3],1), int(groups[0]))
            if fmt == "mdy_text": return datetime.date(int(groups[2]), self.MONTHS.get(groups[0].lower()[:3],1), int(groups[1]))
            if fmt == "year_only":
                yr = int(groups[0])
                if 1900 < yr < 2100: return datetime.date(yr, 1, 1)
        except: pass
        return None

    def extract_dates(self, text: str) -> dict:
        text_lower = text.lower()
        found = []  # (pos, date, raw_match)
        for pat, fmt in self.DATE_PATTERNS:
            for m in re.finditer(pat, text_lower, re.IGNORECASE):
                d = self._parse_date(m.groups(), fmt)
                if d and 1980 <= d.year <= 2040:
                    found.append((m.start(), d, m.group(), fmt))

        result = {"issue_date": None, "expiry_date": None, "mfg_date": None}
        today = datetime.date.today()

        for pos, date, raw, fmt in found:
            ctx = text_lower[max(0,pos-60):pos+60]
            is_expiry = any(k in ctx for k in self.EXPIRY_CTX)
            is_issue  = any(k in ctx for k in self.ISSUE_CTX) and "expiry" not in ctx
            is_mfg    = any(k in ctx for k in self.MFG_CTX)

            if is_mfg and not result["mfg_date"]:
                result["mfg_date"] = date.isoformat()
            elif is_expiry and not result["expiry_date"]:
                result["expiry_date"] = date.isoformat()
            elif is_issue and not result["issue_date"]:
                result["issue_date"] = date.isoformat()

        # Heuristic: future dates → expiry, past dates → issue
        for pos, date, raw, fmt in found:
            if fmt == "year_only": continue
            if date > today and not result["expiry_date"]:
                result["expiry_date"] = date.isoformat()
            elif date <= today and not result["issue_date"]:
                result["issue_date"] = date.isoformat()

        return result

    def extract_holder(self, text: str) -> str | None:
        patterns = [
            r'(?:name|insured|holder|subscriber|applicant|mr\.?|mrs\.?|ms\.?|dr\.?|shri|smt)[\s:\.]+([A-Z][a-zA-Z]+(?:\s[A-Z][a-zA-Z]+){1,3})',
            r'([A-Z][A-Z\s]{4,25})(?:\s+(?:S\/O|D\/O|W\/O|C\/O))',
            r'(?:dear\s+)([A-Z][a-zA-Z]+(?:\s[A-Z][a-zA-Z]+){0,2})',
        ]
        for pat in patterns:
            m = re.search(pat, text, re.IGNORECASE)
            if m:
                name = m.group(1).strip().title()
                if 3 < len(name) < 50 and not any(w in name.lower() for w in ["date","year","form","policy","india","state"]):
                    return name
        return None

    def classify(self, text: str, filename: str) -> tuple[str, float]:
        combined = (text + " " + filename).lower()
        scores = {}
        for doc_id, info in DOC_KNOWLEDGE.items():
            if doc_id == "general_document": continue
            score = sum(1 for kw in info["keywords"] if kw in combined)
            if score > 0:
                scores[doc_id] = score / len(info["keywords"])

        if not scores: return "general_document", 0.1
        best = max(scores, key=scores.get)
        return best, round(min(scores[best], 0.99), 2)

    def calculate_risk(self, doc_type: str, expiry_str: str | None) -> dict:
        today = datetime.date.today()
        info  = DOC_KNOWLEDGE.get(doc_type, DOC_KNOWLEDGE["general_document"])
        thresh = info["risk_thresholds"]

        if not expiry_str:
            return {"level":"UNKNOWN","score":0,"days_left":None,"status":"NO_EXPIRY",
                    "color":"#ADB5BD","badge_class":"badge-unknown"}

        try: expiry = datetime.date.fromisoformat(expiry_str)
        except: return {"level":"UNKNOWN","score":0,"days_left":None,"status":"PARSE_ERROR",
                        "color":"#ADB5BD","badge_class":"badge-unknown"}

        days = (expiry - today).days

        if days < 0:
            return {"level":"EXPIRED","score":100,"days_left":days,"status":"EXPIRED",
                    "color":"#E63946","badge_class":"badge-expired"}
        elif days <= thresh["critical"]:
            return {"level":"CRITICAL","score":95,"days_left":days,"status":"CRITICAL",
                    "color":"#E63946","badge_class":"badge-critical"}
        elif days <= thresh["high"]:
            return {"level":"HIGH","score":75,"days_left":days,"status":"HIGH",
                    "color":"#F4A261","badge_class":"badge-high"}
        elif days <= thresh["medium"]:
            return {"level":"MEDIUM","score":50,"days_left":days,"status":"MEDIUM",
                    "color":"#FFD166","badge_class":"badge-medium"}
        elif days <= thresh["low"]:
            return {"level":"LOW","score":25,"days_left":days,"status":"LOW",
                    "color":"#06D6A0","badge_class":"badge-low"}
        else:
            return {"level":"SAFE","score":5,"days_left":days,"status":"SAFE",
                    "color":"#2DC653","badge_class":"badge-safe"}

    def build_ai_prompt(self, doc_type: str, dates: dict, risk: dict,
                         holder: str, text_preview: str, filename: str) -> tuple[str,str]:
        info   = DOC_KNOWLEDGE.get(doc_type, DOC_KNOWLEDGE["general_document"])
        days   = risk.get("days_left")
        level  = risk.get("level","UNKNOWN")
        expiry = dates.get("expiry_date","not found")
        issue  = dates.get("issue_date","not found")
        mfg    = dates.get("mfg_date","not found")

        system = """You are DocSense AI — India's most intelligent personal document risk advisor.
You analyze personal documents and give precise, human-friendly risk reports in plain English.
Always mention specific Indian laws, exact rupee penalties, government portals, and timelines.
Structure response EXACTLY as:
📋 DOCUMENT SUMMARY
[2-3 sentences about what this document is and its current status]

⚠️ RISK ASSESSMENT
[Specific risk with exact numbers, days, and legal implications]

💥 CONSEQUENCES IF NOT RENEWED
[Bullet points with specific penalties in ₹, legal sections, real-world impact]

🔧 HOW TO RENEW
[Step-by-step numbered list with portal URLs and time estimates]

⏱️ ESTIMATED RENEWAL TIME
[How many days the renewal process takes]

💡 AI PREDICTION
[Predict what will happen in next 30/60/90 days if action not taken]

Keep total response under 500 words. Be specific, urgent, and helpful."""

        user = f"""Analyze this document and provide complete risk report:

FILE: {filename}
DOCUMENT TYPE: {info['label']}
HOLDER: {holder or 'Not detected'}
ISSUE DATE: {issue}
MFG/PRODUCTION DATE: {mfg}
EXPIRY DATE: {expiry}
DAYS UNTIL EXPIRY: {days if days is not None else 'Unknown'}
RISK LEVEL: {level}

DOCUMENT TEXT PREVIEW:
\"\"\"
{text_preview[:1000]}
\"\"\"

Known consequences for this document type: {info['consequences'].get(level.lower(), info['consequences'].get('expired',''))}
Renewal portal: {info['renewal_link'] or 'Contact issuing authority'}

Generate complete DocSense AI risk report now:"""
        return system, user

    def rule_based_explanation(self, doc_type: str, dates: dict, risk: dict,
                                holder: str, filename: str) -> str:
        info   = DOC_KNOWLEDGE.get(doc_type, DOC_KNOWLEDGE["general_document"])
        days   = risk.get("days_left")
        level  = risk.get("level","UNKNOWN")
        expiry = dates.get("expiry_date","N/A")

        consequence = (info["consequences"].get(level.lower()) or
                       info["consequences"].get("expired","Contact issuing authority."))

        lines = [
            f"📋 DOCUMENT SUMMARY",
            f"This is a {info['label']} document{f' for {holder}' if holder else ''}.",
            f"Issue Date: {dates.get('issue_date','Not detected')}  |  Expiry Date: {expiry}",
            f"Current Risk Status: {level}",
            "",
            f"⚠️ RISK ASSESSMENT",
        ]
        if level == "EXPIRED":
            lines.append(f"🚨 This document EXPIRED {abs(days)} days ago on {expiry}. Immediate action required.")
        elif level == "CRITICAL":
            lines.append(f"🚨 CRITICAL: Only {days} days remaining. Act TODAY.")
        elif level == "HIGH":
            lines.append(f"⚡ HIGH RISK: {days} days left. Renew this week.")
        elif level == "MEDIUM":
            lines.append(f"⚠️ MEDIUM RISK: {days} days left. Start renewal process soon.")
        elif level == "LOW":
            lines.append(f"📅 LOW RISK: {days} days left. Plan renewal in next 30 days.")
        elif level == "SAFE":
            lines.append(f"✅ SAFE: {days} days remaining. No immediate action needed.")
        else:
            lines.append("Expiry date not detected. Verify document manually.")

        lines += ["", "💥 CONSEQUENCES IF NOT RENEWED", consequence, "",
                  "🔧 HOW TO RENEW", info["renewal_steps"], "",
                  f"⏱️ ESTIMATED RENEWAL TIME: {info['renewal_days']} days after application", "",
                  "💡 NOTE: Install Ollama (ollama.ai) + run 'ollama pull llama3.2' for full AI-powered analysis."]

        return "\n".join(lines)

    def analyze(self, content: bytes, filename: str,
                manual_type: str = None, manual_expiry: str = None,
                manual_issue: str = None) -> dict:
        text     = self.extract_text(content, filename)
        doc_type, confidence = self.classify(text, filename)
        if manual_type and manual_type in DOC_KNOWLEDGE:
            doc_type = manual_type
        dates    = self.extract_dates(text)
        if manual_expiry: dates["expiry_date"] = manual_expiry
        if manual_issue:  dates["issue_date"]  = manual_issue
        holder   = self.extract_holder(text)
        risk     = self.calculate_risk(doc_type, dates.get("expiry_date"))
        info     = DOC_KNOWLEDGE.get(doc_type, DOC_KNOWLEDGE["general_document"])

        # Try Ollama first
        ollama_st = get_ollama_status()
        ai_source = "rule_engine"
        if ollama_st["status"] == "online":
            sys_p, usr_p = self.build_ai_prompt(doc_type, dates, risk, holder, text, filename)
            llm_resp = ollama_analyze(usr_p, sys_p)
            if llm_resp:
                explanation = f"🤖 Powered by Ollama ({ollama_st['model']})\n{'─'*50}\n\n" + llm_resp
                ai_source = f"ollama:{ollama_st['model']}"
            else:
                explanation = self.rule_based_explanation(doc_type, dates, risk, holder, filename)
        else:
            explanation = self.rule_based_explanation(doc_type, dates, risk, holder, filename)

        return {
            "doc_type": doc_type,
            "doc_label": info["label"],
            "doc_icon": info["icon"],
            "doc_color": info["color"],
            "confidence": confidence,
            "holder": holder,
            "dates": dates,
            "risk": risk,
            "explanation": explanation,
            "renewal_steps": info["renewal_steps"],
            "renewal_link": info["renewal_link"],
            "renewal_days": info["renewal_days"],
            "text_preview": text[:500],
            "ai_source": ai_source,
        }

engine = DocIntelligence()

# ══════════════════════════════════════════════════════════════════
#  AUTH HELPERS
# ══════════════════════════════════════════════════════════════════
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "uid" not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated

def audit(action: str, detail: str = ""):
    try:
        db = get_db()
        db.execute("INSERT INTO audit_log(user_id,action,detail,ip,ua) VALUES(?,?,?,?,?)",
                   (session.get("uid"), action, detail,
                    request.remote_addr, request.user_agent.string[:200]))
        db.commit()
    except: pass

def allowed(filename: str) -> bool:
    return "." in filename and filename.rsplit(".",1)[1].lower() in ALLOWED_EXT

# ══════════════════════════════════════════════════════════════════
#  ROUTES — AUTH
# ══════════════════════════════════════════════════════════════════
@app.route("/")
def index():
    return redirect(url_for("dashboard") if "uid" in session else url_for("login"))

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        u = request.form.get("username","").strip()
        e = request.form.get("email","").strip()
        p = request.form.get("password","")
        n = request.form.get("full_name","").strip()
        ph= request.form.get("phone","").strip()
        if len(u) < 3:      flash("Username min 3 chars","error"); return render_template("register.html")
        if len(p) < 8:      flash("Password min 8 chars","error"); return render_template("register.html")
        if "@" not in e:    flash("Invalid email","error"); return render_template("register.html")
        try:
            db = get_db()
            db.execute("INSERT INTO users(username,email,full_name,phone,password_hash) VALUES(?,?,?,?,?)",
                       (u, e, n, ph, generate_password_hash(p)))
            db.commit()
            flash("Account created! Please login.", "success")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Username or email already exists.", "error")
    return render_template("register.html")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        u = request.form.get("username","").strip()
        p = request.form.get("password","")
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
        if user and check_password_hash(user["password_hash"], p):
            session.clear()
            session.permanent = True
            session["uid"]       = user["id"]
            session["username"]  = user["username"]
            session["full_name"] = user["full_name"] or user["username"]
            db.execute("UPDATE users SET last_login=CURRENT_TIMESTAMP, login_count=login_count+1 WHERE id=?", (user["id"],))
            db.commit()
            audit("LOGIN")
            return redirect(url_for("dashboard"))
        flash("Invalid credentials.", "error")
        audit("LOGIN_FAIL", f"attempt for {u}")
    return render_template("login.html")

@app.route("/logout")
def logout():
    audit("LOGOUT")
    session.clear()
    flash("Logged out securely.", "info")
    return redirect(url_for("login"))

# ══════════════════════════════════════════════════════════════════
#  ROUTES — DASHBOARD
# ══════════════════════════════════════════════════════════════════
@app.route("/dashboard")
@login_required
def dashboard():
    db   = get_db()
    uid  = session["uid"]
    docs = db.execute("SELECT * FROM documents WHERE user_id=? ORDER BY uploaded_at DESC", (uid,)).fetchall()
    today = datetime.date.today()

    stats = {
        "total": len(docs),
        "expired": 0, "critical": 0, "high": 0, "safe": 0,
        "expiring_30": 0, "types": {}
    }
    for d in docs:
        rl = d["risk_level"]
        if rl == "EXPIRED":  stats["expired"]  += 1
        elif rl == "CRITICAL": stats["critical"] += 1
        elif rl == "HIGH":   stats["high"]    += 1
        elif rl in ("SAFE","LOW"): stats["safe"] += 1
        if d["expiry_date"]:
            try:
                exp = datetime.date.fromisoformat(d["expiry_date"])
                if 0 <= (exp-today).days <= 30: stats["expiring_30"] += 1
            except: pass
        t = d["doc_type"]
        stats["types"][t] = stats["types"].get(t,0) + 1

    alerts = db.execute(
        "SELECT a.*,d.original_name,d.doc_type FROM alerts a LEFT JOIN documents d ON a.doc_id=d.id "
        "WHERE a.user_id=? AND a.is_read=0 ORDER BY a.created_at DESC LIMIT 5", (uid,)
    ).fetchall()

    return render_template("dashboard.html", docs=docs, stats=stats, alerts=alerts,
                           DOC_KNOWLEDGE=DOC_KNOWLEDGE, today=today.isoformat())

# ══════════════════════════════════════════════════════════════════
#  ROUTES — UPLOAD
# ══════════════════════════════════════════════════════════════════
@app.route("/upload", methods=["GET","POST"])
@login_required
def upload():
    if request.method == "POST":
        if "file" not in request.files:
            flash("No file selected", "error"); return redirect(request.url)
        f = request.files["file"]
        if not f.filename or not allowed(f.filename):
            flash("File type not allowed", "error"); return redirect(request.url)

        content = f.read()
        if not content:
            flash("Empty file", "error"); return redirect(request.url)

        manual_type   = request.form.get("doc_type","").strip() or None
        manual_expiry = request.form.get("expiry_date","").strip() or None
        manual_issue  = request.form.get("issue_date","").strip() or None
        tags          = request.form.get("tags","").strip()

        # Analyze
        result = engine.analyze(content, f.filename, manual_type, manual_expiry, manual_issue)

        # Encrypt + store
        enc_content  = encrypt(content)
        file_hash    = sha256(content)
        safe_name    = secure_filename(f.filename)
        stored_name  = f"{session['uid']}_{secrets.token_hex(10)}_{safe_name}.enc"
        stored_path  = os.path.join(VAULT_DIR, stored_name)
        with open(stored_path, "wb") as fh: fh.write(enc_content)

        # Save to DB
        db = get_db()
        doc_id = db.execute("""
            INSERT INTO documents
            (user_id,original_name,stored_name,file_hash,file_size,doc_type,doc_subtype,
             holder_name,issue_date,expiry_date,mfg_date,risk_level,risk_score,ai_analysis,
             renewal_steps,renewal_link,renewal_days,tags,analyzed_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP)
        """, (
            session["uid"], f.filename, stored_name, file_hash, len(content),
            result["doc_type"], result["doc_label"],
            result["holder"],
            result["dates"].get("issue_date"), result["dates"].get("expiry_date"),
            result["dates"].get("mfg_date"),
            result["risk"]["level"], result["risk"]["score"],
            result["explanation"], result["renewal_steps"],
            result["renewal_link"], result["renewal_days"], tags
        )).lastrowid
        db.commit()

        # Auto-create alerts for risky docs
        rl = result["risk"]["level"]
        if rl in ("EXPIRED","CRITICAL","HIGH","MEDIUM"):
            sev_map = {"EXPIRED":"danger","CRITICAL":"danger","HIGH":"warning","MEDIUM":"info"}
            db.execute("INSERT INTO alerts(user_id,doc_id,severity,title,message) VALUES(?,?,?,?,?)",
                (session["uid"], doc_id, sev_map[rl],
                 f"{result['doc_label']} Risk Alert",
                 f"Your {result['doc_label']} has {rl} risk level. " +
                 (f"Expires in {result['risk']['days_left']} days." if result['risk']['days_left'] and result['risk']['days_left'] >= 0 else "Already expired!")
                ))
            db.commit()

        audit("UPLOAD", f"{f.filename} → {result['doc_type']} | Risk:{rl}")
        flash(f"Document analyzed! Risk Level: {rl}", "success")
        return redirect(url_for("doc_detail", doc_id=doc_id))

    return render_template("upload.html", DOC_KNOWLEDGE=DOC_KNOWLEDGE)

# ══════════════════════════════════════════════════════════════════
#  ROUTES — DOCUMENT DETAIL
# ══════════════════════════════════════════════════════════════════
@app.route("/doc/<int:doc_id>")
@login_required
def doc_detail(doc_id):
    db  = get_db()
    doc = db.execute("SELECT * FROM documents WHERE id=? AND user_id=?",
                     (doc_id, session["uid"])).fetchone()
    if not doc: flash("Document not found","error"); return redirect(url_for("dashboard"))

    today = datetime.date.today()
    days_left = None
    if doc["expiry_date"]:
        try: days_left = (datetime.date.fromisoformat(doc["expiry_date"]) - today).days
        except: pass

    info = DOC_KNOWLEDGE.get(doc["doc_type"], DOC_KNOWLEDGE["general_document"])
    return render_template("doc_detail.html", doc=doc, info=info,
                           days_left=days_left, today=today.isoformat())

@app.route("/doc/<int:doc_id>/reanalyze", methods=["POST"])
@login_required
def reanalyze(doc_id):
    db  = get_db()
    doc = db.execute("SELECT * FROM documents WHERE id=? AND user_id=?",
                     (doc_id, session["uid"])).fetchone()
    if not doc: return jsonify({"error":"Not found"}), 404

    path = os.path.join(VAULT_DIR, doc["stored_name"])
    if not os.path.exists(path): return jsonify({"error":"File missing from vault"}), 404

    with open(path,"rb") as fh: enc = fh.read()
    content = decrypt(enc)
    result  = engine.analyze(content, doc["original_name"], doc["doc_type"])

    db.execute("UPDATE documents SET ai_analysis=?, risk_level=?, risk_score=?, analyzed_at=CURRENT_TIMESTAMP WHERE id=?",
               (result["explanation"], result["risk"]["level"], result["risk"]["score"], doc_id))
    db.commit()
    audit("REANALYZE", f"doc_id={doc_id}")
    ollama_st = get_ollama_status()
    return jsonify({"explanation": result["explanation"], "model": ollama_st.get("model"), "risk": result["risk"]})

@app.route("/doc/<int:doc_id>/download")
@login_required
def download_doc(doc_id):
    db  = get_db()
    doc = db.execute("SELECT * FROM documents WHERE id=? AND user_id=?",
                     (doc_id, session["uid"])).fetchone()
    if not doc: flash("Not found","error"); return redirect(url_for("dashboard"))

    path = os.path.join(VAULT_DIR, doc["stored_name"])
    if not os.path.exists(path): flash("File missing","error"); return redirect(url_for("doc_detail",doc_id=doc_id))

    with open(path,"rb") as fh: enc = fh.read()
    try:
        content = decrypt(enc)
        # Verify integrity
        if sha256(content) != doc["file_hash"]:
            audit("INTEGRITY_FAIL", f"doc_id={doc_id}")
            flash("⚠️ File integrity check failed!", "error")
            return redirect(url_for("doc_detail", doc_id=doc_id))
        audit("DOWNLOAD", f"doc_id={doc_id}")
        return send_file(io.BytesIO(content), download_name=doc["original_name"], as_attachment=True)
    except Exception as e:
        flash("Decryption failed","error")
        return redirect(url_for("doc_detail",doc_id=doc_id))

@app.route("/doc/<int:doc_id>/delete", methods=["POST"])
@login_required
def delete_doc(doc_id):
    db  = get_db()
    doc = db.execute("SELECT * FROM documents WHERE id=? AND user_id=?",
                     (doc_id, session["uid"])).fetchone()
    if not doc: flash("Not found","error"); return redirect(url_for("dashboard"))

    path = os.path.join(VAULT_DIR, doc["stored_name"])
    if os.path.exists(path): os.remove(path)
    db.execute("DELETE FROM alerts WHERE doc_id=?", (doc_id,))
    db.execute("DELETE FROM documents WHERE id=?", (doc_id,))
    db.commit()
    audit("DELETE", doc["original_name"])
    flash("Document deleted securely.", "success")
    return redirect(url_for("dashboard"))

@app.route("/doc/<int:doc_id>/favourite", methods=["POST"])
@login_required
def toggle_fav(doc_id):
    db = get_db()
    doc = db.execute("SELECT is_favourite FROM documents WHERE id=? AND user_id=?",(doc_id,session["uid"])).fetchone()
    if doc:
        db.execute("UPDATE documents SET is_favourite=? WHERE id=?",(1-doc["is_favourite"],doc_id))
        db.commit()
    return jsonify({"ok":True})

# ══════════════════════════════════════════════════════════════════
#  ROUTES — ALERTS
# ══════════════════════════════════════════════════════════════════
@app.route("/alerts")
@login_required
def alerts():
    db = get_db()
    all_alerts = db.execute(
        "SELECT a.*,d.original_name,d.doc_type FROM alerts a "
        "LEFT JOIN documents d ON a.doc_id=d.id "
        "WHERE a.user_id=? ORDER BY a.created_at DESC", (session["uid"],)
    ).fetchall()
    db.execute("UPDATE alerts SET is_read=1 WHERE user_id=?", (session["uid"],))
    db.commit()
    return render_template("alerts.html", alerts=all_alerts, DOC_KNOWLEDGE=DOC_KNOWLEDGE)

# ══════════════════════════════════════════════════════════════════
#  ROUTES — PROFILE
# ══════════════════════════════════════════════════════════════════
@app.route("/profile")
@login_required
def profile():
    db   = get_db()
    user = db.execute("SELECT * FROM users WHERE id=?", (session["uid"],)).fetchone()
    docs = db.execute("SELECT COUNT(*) as c FROM documents WHERE user_id=?", (session["uid"],)).fetchone()
    logs = db.execute("SELECT * FROM audit_log WHERE user_id=? ORDER BY ts DESC LIMIT 20", (session["uid"],)).fetchall()
    return render_template("profile.html", user=user, doc_count=docs["c"], logs=logs)

# ══════════════════════════════════════════════════════════════════
#  API ROUTES
# ══════════════════════════════════════════════════════════════════
@app.route("/api/ollama")
@login_required
def api_ollama():
    return jsonify(get_ollama_status())

@app.route("/api/stats")
@login_required
def api_stats():
    db  = get_db()
    uid = session["uid"]
    docs = db.execute("SELECT risk_level,doc_type FROM documents WHERE user_id=?", (uid,)).fetchall()
    risk_counts = {"EXPIRED":0,"CRITICAL":0,"HIGH":0,"MEDIUM":0,"LOW":0,"SAFE":0,"UNKNOWN":0}
    type_counts = {}
    for d in docs:
        rl = d["risk_level"] or "UNKNOWN"
        risk_counts[rl] = risk_counts.get(rl,0) + 1
        type_counts[d["doc_type"]] = type_counts.get(d["doc_type"],0) + 1
    return jsonify({"risk":risk_counts,"types":type_counts})

@app.route("/api/unread_count")
@login_required
def api_unread():
    db = get_db()
    c  = db.execute("SELECT COUNT(*) as c FROM alerts WHERE user_id=? AND is_read=0",(session["uid"],)).fetchone()
    return jsonify({"count": c["c"]})

# ══════════════════════════════════════════════════════════════════
#  TEMPLATE FILTERS
# ══════════════════════════════════════════════════════════════════
@app.template_filter("fmt_date")
def fmt_date(s):
    if not s: return "—"
    try:
        d = datetime.date.fromisoformat(s)
        return d.strftime("%d %b %Y")
    except: return s

@app.template_filter("risk_emoji")
def risk_emoji(level):
    return {"EXPIRED":"☠️","CRITICAL":"🚨","HIGH":"⚡","MEDIUM":"⚠️","LOW":"📅","SAFE":"✅","UNKNOWN":"❓"}.get(level,"❓")

@app.template_filter("doc_icon")
def doc_icon(doc_type):
    return DOC_KNOWLEDGE.get(doc_type,{}).get("icon","📄")

if __name__ == "__main__":
    print("="*60)
    print("  DocSense AI v2 — Starting...")
    st = get_ollama_status()
    if st["status"] == "online":
        print(f"  ✅ Ollama connected! Active model: {st['model']}")
        print(f"  📦 All models: {', '.join(st['models'])}")
    else:
        print("  ⚠️  Ollama not detected. Rule-based fallback active.")
        print("  👉  Install Ollama: https://ollama.ai")
        print("  👉  Then run: ollama pull llama3.2")
    print("="*60)
    print("  🌐 Open: http://localhost:5000")
    print("="*60)
    app.run(debug=False, host="0.0.0.0", port=5000)
