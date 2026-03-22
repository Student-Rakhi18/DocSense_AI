# 🧠 DocSense AI v2 — Setup Guide
## AI-Powered Document Intelligence & Risk Alert System

---

## 🖥️ STEP 1: Python Install Karo

Python 3.10 ya upar chahiye.

**Check karo:**
```
python --version
```

Agar Python nahi hai → https://www.python.org/downloads/ pe jao

---

## 📦 STEP 2: Project Files Extract Karo

ZIP file ko kisi folder mein extract karo, jaise:
```
C:\Users\YourName\DocSenseAI\
```

---

## 🔧 STEP 3: Dependencies Install Karo

Terminal/Command Prompt kholо aur project folder mein jao:

```bash
cd C:\Users\YourName\DocSenseAI

pip install flask werkzeug cryptography
```

✅ Bas teen hi package chahiye — koi heavy AI library nahi!

---

## 🤖 STEP 4: Ollama Install Karo (AI Engine)

Ollama ek FREE, local AI engine hai. Yahan se download karo:

### 👉 https://ollama.ai

**Windows/Mac/Linux sab ke liye available hai.**

Install hone ke baad, ek AI model download karo:

```bash
# Recommended (3.8GB) — best quality:
ollama pull llama3.2

# Ya lightweight option (1.9GB):
ollama pull phi3

# Ya:
ollama pull mistral
```

⚠️ Note: Ek baar download hoga, phir koi internet nahi chahiye!

---

## 🚀 STEP 5: App Chalao

### Terminal 1 — Ollama Start Karo:
```bash
ollama serve
```
(Yeh background mein chalta rahega)

### Terminal 2 — DocSense AI Start Karo:
```bash
cd C:\Users\YourName\DocSenseAI
python app.py
```

---

## 🌐 STEP 6: Browser Mein Kholо

```
http://localhost:5000
```

**Register karo → Login karo → Document Upload karo!**

---

## 📋 Kaise Use Karo

### Document Upload:
1. "Upload Document" pe click karo
2. File drag-drop karo ya click karke select karo
3. "Analyze with AI" click karo
4. AI khud se:
   - Document type detect karega (Insurance, Passport, DL, etc.)
   - Expiry date dhundhega
   - Risk level batayega (SAFE / LOW / MEDIUM / HIGH / CRITICAL / EXPIRED)
   - Ollama se full explanation generate karega
   - Renewal steps aur direct government portal link dega

### Kya Kya Documents Upload Kar Sakte Ho:
- 🛂 Passport
- 🚗 Driving License
- 🛡️ Life / Health / Vehicle Insurance
- 🪪 Aadhaar Card
- 💳 PAN Card
- 💰 Income Tax Return (ITR)
- 🏦 Loan Documents
- 🏠 Property / Rental Agreement
- 💊 Medical Prescription
- 💉 Vaccination Record
- 📊 GST Certificate
- 💹 Fixed Deposit
- 📜 Professional License
- 🎓 Education Certificate
- Aur bhi bahut saare...

---

## 🔒 Security Features

| Feature | Technology |
|---|---|
| File Encryption | AES-256 Fernet |
| Password Hashing | PBKDF2-SHA256 |
| File Integrity | SHA-256 hash verification |
| Vault Storage | Encrypted + randomized filenames |
| Session Security | Secure Flask sessions |
| Access Control | User isolation (owner-only access) |
| Audit Trail | Complete log of all actions |
| SQL Safety | Parameterized queries (no injection) |

---

## ❓ Troubleshooting

**Q: "Ollama not detected" show ho raha hai?**
A: `ollama serve` command run karo Terminal 1 mein

**Q: Document type galat detect hua?**
A: Upload page pe "Document Type" dropdown se manually select karo

**Q: Expiry date detect nahi hui?**
A: Upload page pe "Expiry Date" manually fill karo — phir AI us date ke saath analysis karega

**Q: App slow hai?**
A: Ollama first time thoda slow hoga — model load ho raha hai. Uske baad fast rahega.

**Q: Port 5000 already in use?**
A: `python app.py` ke baad error aaye to:
```bash
# Windows:
netstat -ano | findstr :5000
# Then kill that process, or change port in app.py:
app.run(port=5001)
```

---

## 📁 File Structure

```
DocSenseAI/
├── app.py              ← Main application (all logic here)
├── requirements.txt    ← Python packages
├── README.md           ← This guide
├── docsense.db         ← Auto-created database (DO NOT DELETE)
├── .vault.key          ← Encryption key (DO NOT SHARE/DELETE)
├── secure_vault/       ← Encrypted document storage
└── templates/          ← UI templates
    ├── base.html
    ├── login.html
    ├── register.html
    ├── dashboard.html
    ├── upload.html
    ├── doc_detail.html
    ├── alerts.html
    └── profile.html
```

⚠️ IMPORTANT: `.vault.key` file kabhi delete mat karo — isse aapke documents decrypt hote hain!

---

## 🌟 Features Summary

- ✅ **Auto Document Detection** — AI khud pata karta hai document type
- ✅ **Date Extraction** — Expiry, issue, manufacturing dates auto-extract
- ✅ **Risk Prediction** — 6 levels: SAFE → LOW → MEDIUM → HIGH → CRITICAL → EXPIRED
- ✅ **Ollama AI Explanation** — Natural language mein full risk report
- ✅ **Renewal Guide** — Step-by-step instructions + government portal links
- ✅ **Direct Portal Links** — Ek click mein renewal portal
- ✅ **Renewal Time Estimate** — Kitne din lagenge
- ✅ **AES-256 Encryption** — Har file encrypt hoti hai
- ✅ **Secure Download** — Hash verification ke saath
- ✅ **Alert System** — Auto alerts for risky documents
- ✅ **Audit Log** — Poora activity trail
- ✅ **Re-analyze** — Koi bhi purana document Ollama se dobara analyze karo
- ✅ **Search & Filter** — Dashboard mein quick search
- ✅ **17+ Document Types** — Comprehensive coverage

---

Made with ❤️ using Python + Flask + Ollama AI
