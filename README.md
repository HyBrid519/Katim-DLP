# Katim | كاتم — Zero-Knowledge AI Data Loss Prevention (AI-DLP)

> **On-Premise AI Firewall & Reversible Pseudonymization Engine Protecting Egyptian & MENA Enterprises from Shadow AI Data Leaks Under PDPL Law 151/2020**  
> **Event:** Tech for Impact Hackathon (Egypt, Dec 6–10) · **Track:** Cybersecurity (AI-Powered DLP) · **University:** Sphinx University

---

## Current Repository Status — Milestone 0 (Pre-Hackathon Prototype)

In alignment with our declared **Prototype in development** stage in [`Katim_Technical_Brief.pdf`](Katim_Technical_Brief.pdf), this repository currently contains the **unit-tested deterministic Egyptian validation core** and **locked architecture/API/database contracts** prepared ahead of the 4-day hackathon sprint:

- **Built & Unit-Tested Today (`Milestone 0`):**
  - **Layer 0 — Egyptian & Arabic Text Normalizer (`backend/katim/normalizer/`):** Converts Eastern/Extended Arabic-Indic numerals (`٠-٩`) to ASCII, collapses intra-number spaces/hyphens (`298-0415-0102345`), strips Tatweel/Tashkeel/zero-width evasion marks, and unifies Arabic orthography variants (Alef, Ta Marbuta, Ya) while preserving **exact `[start, end)` character offsets** into the raw prompt.
  - **Layer 1 — Deterministic Mathematical & Structural Validators (`backend/katim/validators/`):**
    - **14-Digit Egyptian National ID:** Validates century (`2`/`3`), real leap-year-aware calendar `YYMMDD` (`<= today`), official Civil Registry governorate codes (`01`–`35`, `88`), and suppresses false positives on 14-digit order/invoice/ticket numbers.
    - **Egyptian IBAN (29 chars):** Verifies `EG` + 27 digits via ISO 13616 `MOD-97 == 1`.
    - **Payment Cards (Luhn):** Verifies 13–19 digit PANs across **Egyptian Meeza** (`5078xx`), Visa, Mastercard, and Amex.
    - **Egyptian Mobile / E-Wallets & InstaPay:** Recognizes `010/011/012/015` (`+20` / `0020` aware) and `handle@instapay` IPAs (while ignoring corporate email domains like `support@instapay.eg`).
    - **High-Entropy Secret Scanner:** Combines provider signatures (Paymob, Stripe, AWS, JWT, PEM private keys, PostgreSQL/MongoDB/Redis connection URIs) with contextual **Shannon entropy (`H(X) > 4.2` bits/char)**, while whitelisting safe env-var references (`os.environ["PAYMOB_KEY"]`).
  - **Locked Architecture Contracts (`backend/katim/contracts/` & `backend/schema.sql`):**
    - Pydantic v2 schemas for `POST /api/v1/analyze`, `/events`, `/stats`, and `/health`.
    - Plug-and-play `EntityDetector` protocol ready for Microsoft Presidio + local Arabic NER.
    - Zero-PII SQLite `incidents` DDL (`backend/schema.sql`) with strict SQL `CHECK` constraints guaranteeing **0 bytes of raw customer PII** are persisted on the server.

---

## Repository Structure

```text
.
├── backend/
│   ├── schema.sql                      # Locked Zero-PII SQLite `incidents` DDL
│   └── katim/
│       ├── contracts/
│       │   ├── api.py                  # Locked Pydantic v2 REST contracts (/api/v1/analyze, etc.)
│       │   └── detector.py             # EntityDetector protocol, EntityMatch & PDPL/FRA policy weights
│       ├── normalizer/
│       │   └── text_normalizer.py      # Layer 0: Arabic/numeral normalizer with exact raw-offset map
│       └── validators/
│           ├── national_id.py          # 14-digit Egyptian National ID structural parser
│           ├── financial.py            # Egyptian IBAN (MOD-97) & Payment Cards (Luhn + Meeza)
│           ├── telecom.py              # Egyptian Mobile/Wallets (+20/0020) & InstaPay IPA handles
│           ├── secrets.py              # Paymob/Stripe/AWS/JWT/PEM/DB URI + Shannon entropy scanner
│           └── registry.py             # Unified Layer1Scanner, overlap resolver & risk router
├── tests/                              # Comprehensive 100% synthetic pytest suite
├── docs/brief/                         # HTML source & build script for Katim_Technical_Brief.pdf
├── Katim_Technical_Brief.pdf           # 14-page Technical, Product & Business Brief
└── pyproject.toml                      # Package metadata & pytest configuration
```

---

## Quickstart — Running the Unit Test Suite

Requires **Python 3.11+**, `pydantic>=2.0`, and `pytest`:

```bash
pip install -e ".[dev]"
pytest
```

Or run directly without editable install (`pyproject.toml` configures `pythonpath = ["backend"]`):

```bash
python -m pytest -v
```

*All unit test fixtures and examples use 100% synthetic identifiers and placeholder keys.*

---

## 4-Day Hackathon Build Roadmap (Dec 6–9 -> Dec 10 Live Judging)

| Milestone | Schedule | Planned Components | Status |
|---|---|---|---|
| **Milestone 0** | Pre-Hackathon | Layer 0 Normalizer, Layer 1 Egyptian Math/Secret Validators, Locked Pydantic API Contracts, Zero-PII `schema.sql`, Synthetic `pytest` Suite | **Completed** |
| **Day 1** | Dec 6 | FastAPI `/api/v1/analyze` monolith + SQLite telemetry store; Manifest V3 Chrome Extension pre-submit UI hook on `chatgpt.com`; SOC Dashboard shell | Scheduled (Hackathon) |
| **Day 2** | Dec 7 | Layer 2 Local Arabic & Franco-Arab NER (`Microsoft Presidio` + `GLiNER` / `CAMeLBERT-NER`); Browser `chrome.storage.session` vault + live DOM Rehydration; Red Hard-Block Modal | Scheduled (Hackathon) |
| **Day 3** | Dec 8 | False-positive & RTL/LTR edge-case tuning; Offline AI Chat Simulator (`/ai-chat-sim` fallback); 1-click **PDPL Law 151/2020 & FRA** PDF/HTML Audit Report | Scheduled (Hackathon) |
| **Day 4** | Dec 9 | UI toast/badge polish, 7-day synthetic Fintech telemetry seed, 2:00 PM Hard Code Freeze, and live 3-minute stage rehearsals | Scheduled (Hackathon) |

---

## Team — Sphinx University

1. **Abdelrhman Ahmed Zeyada** — AI & Egyptian Detection Lead  
2. **Ibrahim Mostafa Ibrahim** — Extension & Security UX Lead  
3. **Mina Hany Mayez** — Backend & SOC Dashboard Lead  
4. **Youssef Ashraf Lahzie** — Product, Business & Demo Lead
