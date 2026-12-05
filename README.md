# PII Guardian — Privacy Firewall for Modern Data & AI Workflows

PII Guardian is a local academic prototype that inspects text and supported documents for selected sensitive-data patterns before sharing. It estimates exposure risk using destination context, recommends a policy action, creates a sanitised text export for file scans, and records minimal audit metadata.

## Highlights

- **Text Inspector:** inspect text entered in the dashboard.
- **Document & File Scanner:** upload PDF, DOCX, TXT or CSV files (maximum 5 MB) and scan extracted text.
- **Privacy-first processing:** uploaded files are processed in memory and are not written to disk by the application.
- **Sanitised text export:** download extracted text with detected values redacted. This is a `.txt` export, not a reconstruction of the original document layout.
- **Pattern-based detection:** email addresses, phone-like values, Indian PAN-shaped identifiers, Aadhaar-like 12-digit values, selected API-key/secret formats, and payment-card-like values checked with Luhn.
- **Context-aware assessment:** considers destination trust and selected purpose when calculating an illustrative risk score.
- **Five policy outcomes:** `ALLOW`, `WARN`, `SANITIZE`, `REQUIRE_APPROVAL`, and `BLOCK`.
- **Minimal audit trail:** stores decision metadata and categories, not submitted text or matched values.
- **Automated tests:** includes unit tests for detection, policy decisions and supported file extraction.

## Quick start — Windows

1. Extract the project ZIP and open the `pii_guardian` folder.
2. Open a terminal in that folder.
3. Install the PDF reader dependency:

   ```bash
   py -m pip install -r requirements.txt
   ```

4. Start the application:

   ```bash
   py app.py
   ```

5. Open <http://127.0.0.1:8000> in your browser. Keep the terminal open while using the app. Press `Ctrl+C` to stop it.

You can also double-click `run_windows.bat`; it installs the listed dependency before starting the server.

## macOS / Linux

```bash
python3 -m pip install -r requirements.txt
python3 app.py
```

Then open <http://127.0.0.1:8000>.

## Supported file types and limitations

| Format | Support | Notes |
|---|---|---|
| PDF | Yes | Text-based PDFs; image-only/scanned PDFs are not OCR-scanned. |
| DOCX | Yes | Extracts text from the main Word document body. |
| TXT | Yes | UTF-8 text. |
| CSV | Yes | UTF-8 CSV values. |

Uploads are limited to 5 MB, PDF files to 100 pages, and extracted content to 500,000 characters. Unsupported types are rejected. Uploaded bytes are processed in memory and not saved to disk. Audit events retain scan type, file extension, decision, risk and detected categories, but not the filename, original document or matched values.

The sanitised download is plain extracted text; it does not preserve original PDF/DOCX formatting, images, tables or metadata. Review it before using it. Password-protected, damaged or image-only PDFs may not be readable.

## Run tests

```bash
py -m unittest discover -s tests -v
```

## API

- `GET /api/health` — service health.
- `POST /api/inspect` — inspect JSON text payload.
- `POST /api/scan-file` — inspect multipart file upload (`file`, `destination`, `purpose`).
- `GET /api/audit` — latest audit events.

## Project structure

```text
pii_guardian/
├── app.py
├── static/index.html
├── tests/test_app.py
├── run_windows.bat
├── run_mac_linux.sh
├── requirements.txt
├── README.md
├── LICENSE
└── .github/workflows/
```

## Scope and limitations

This is an academic demonstrator, not a production data-loss-prevention or antivirus product. It scans readable text for configured patterns; it does not detect malware, macros, malicious links, hidden embedded objects or all possible sensitive data. Detection can produce false positives and false negatives. Aadhaar detection checks only a 12-digit shape and does not validate an Aadhaar number. Phone detection is broad. Risk scores and policy rules are illustrative. Approval is simulated. The app does not intercept or transmit real outbound traffic. Use synthetic examples only, never live credentials or real personal information.


## Deploy on Render

This project includes a `render.yaml` blueprint. Push the project to a GitHub repository, then in Render choose **New + → Blueprint**, connect the repository, and deploy the `render.yaml` service. Render provides the `PORT` environment variable; the server binds to `0.0.0.0` for hosted access. The health check is `/api/health`.

**Public-demo safety:** this is an educational prototype, not a production security gateway. Do not upload real personal data, credentials, financial information, confidential documents, or sensitive files to a public deployment. The demo has no user authentication or per-user audit isolation. Use synthetic test files only. The local JSONL audit log may be ephemeral on hosting platforms.
