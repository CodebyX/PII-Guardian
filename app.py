from __future__ import annotations
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse
from pathlib import Path
from datetime import datetime, timezone
import json, re, uuid, io, zipfile, csv, os
from email.parser import BytesParser
from email.policy import default as email_policy
import xml.etree.ElementTree as ET

BASE = Path(__file__).resolve().parent
STATIC = BASE / "static"
AUDIT_FILE = BASE / "data" / "audit_log.jsonl"
AUDIT_FILE.parent.mkdir(exist_ok=True)

RULES = [
    ("EMAIL", "Email address", re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")),
    ("PAN", "Indian PAN", re.compile(r"(?i)\b[A-Z]{5}[0-9]{4}[A-Z]\b")),
    ("API_KEY", "Possible API key / secret", re.compile(r"(?i)\b(?:sk(?:[_-](?:test|live))?[_-][A-Za-z0-9_-]{16,}|api[_-]?key\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{12,}|secret\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{12,})")),
    ("CARD", "Payment card number", re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")),
    ("AADHAAR", "Aadhaar-like 12-digit number", re.compile(r"(?<!\d)(?:\d[ -]?){11}\d(?!\d)")),
    ("PHONE", "Phone number", re.compile(r"(?<!\w)(?:\+?\d{1,3}[- .]?)?(?:\d[- .]?){9,12}\d(?!\w)")),
]

def luhn_ok(value: str) -> bool:
    digits = re.sub(r"\D", "", value)
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    parity = len(digits) % 2
    for i, ch in enumerate(digits):
        n = int(ch)
        if i % 2 == parity:
            n *= 2
            if n > 9: n -= 9
        total += n
    return total % 10 == 0

def detect(content: str):
    found = []
    occupied = []
    for rule_id, label, pattern in RULES:
        for match in pattern.finditer(content):
            value = match.group(0)
            if rule_id == "CARD" and not luhn_ok(value):
                continue
            if rule_id == "AADHAAR":
                digits = re.sub(r"\D", "", value)
                if len(digits) != 12:
                    continue
            # Avoid duplicate/overlapping matches from broad phone/card patterns.
            if any(match.start() < end and match.end() > start for start, end in occupied):
                continue
            occupied.append((match.start(), match.end()))
            found.append({
                "rule_id": rule_id, "category": label,
                "start": match.start(), "end": match.end(),
                "masked_preview": mask_value(value, rule_id)
            })
    found.sort(key=lambda x: x["start"])
    return found

def mask_value(value: str, rule_id: str) -> str:
    if rule_id == "EMAIL":
        name, _, domain = value.partition("@")
        return (name[:1] + "***@" + domain) if domain else "***"
    digits = re.sub(r"\D", "", value)
    if len(digits) <= 4:
        return "*" * len(value)
    return "*" * (len(digits)-4) + digits[-4:]

def sanitize(content: str, matches):
    result = content
    for item in sorted(matches, key=lambda x: x["start"], reverse=True):
        result = result[:item["start"]] + f"[REDACTED:{item['rule_id']}]" + result[item["end"]:]
    return result

def assess(matches, destination, purpose):
    dest = (destination or "unknown").lower()
    categories = {m["rule_id"] for m in matches}
    factors = []
    score = 0
    if categories:
        score += min(35, 12 * len(categories))
        factors.append(f"{len(categories)} sensitive-data category/categories detected")
    if dest in ("public_ai", "public website", "public"):
        score += 40; factors.append("Destination is public")
    elif dest in ("external_cloud", "third_party_api", "external"):
        score += 25; factors.append("Destination is an external service")
    elif dest in ("unknown", ""):
        score += 20; factors.append("Destination trust is unknown")
    else:
        factors.append("Destination is marked as internal/trusted")
    if purpose.lower() in ("testing", "unknown", ""):
        score += 5; factors.append("Purpose is general or unspecified")
    score = min(score, 100)
    level = "LOW" if score < 25 else "MEDIUM" if score < 55 else "HIGH"
    return score, level, factors

def decide(matches, destination, risk_level):
    if not matches:
        return "ALLOW", "No configured sensitive patterns were detected."
    categories = {m["rule_id"] for m in matches}
    dest = (destination or "unknown").lower()
    critical = bool(categories & {"API_KEY", "CARD", "AADHAAR"})
    if dest in ("public_ai", "public website", "public") and critical:
        return "BLOCK", "High-impact sensitive data must not be sent to a public destination."
    if dest in ("unknown", "") and critical:
        return "REQUIRE_APPROVAL", "Sensitive data was found and the destination trust level is unknown."
    if risk_level == "HIGH":
        return "SANITIZE", "High exposure risk: redact detected values before sharing."
    return "WARN", "Sensitive data was detected; review the content and destination before sharing."

MAX_UPLOAD_BYTES = 5 * 1024 * 1024
MAX_EXTRACTED_CHARS = 500_000
ALLOWED_EXTENSIONS = {".pdf", ".docx", ".txt", ".csv"}

def extract_uploaded_text(filename: str, data: bytes) -> str:
    """Extract text from supported document formats without saving uploads to disk."""
    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise ValueError("Unsupported file type. Upload PDF, DOCX, TXT or CSV files only.")
    if not data or len(data) > MAX_UPLOAD_BYTES:
        raise ValueError("The file is empty or exceeds the 5 MB upload limit.")
    if ext == ".txt" or ext == ".csv":
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise ValueError("This file must use UTF-8 text encoding.")
        if ext == ".csv":
            # Parse CSV structure before scanning; keep original cell text for inspection.
            try:
                rows = list(csv.reader(io.StringIO(text)))
                text = "\n".join(", ".join(row) for row in rows)
            except csv.Error:
                raise ValueError("The CSV file could not be parsed.")
        return text[:MAX_EXTRACTED_CHARS]
    if ext == ".docx":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                names = set(archive.namelist())
                if "word/document.xml" not in names:
                    raise ValueError("The DOCX file is invalid or unsupported.")
                document_info = archive.getinfo("word/document.xml")
                if document_info.file_size > 10 * 1024 * 1024:
                    raise ValueError("The DOCX document content is too large to inspect safely.")
                xml_bytes = archive.read("word/document.xml")
            root = ET.fromstring(xml_bytes)
            ns = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
            paragraphs = []
            for paragraph in root.findall(".//w:p", ns):
                parts = [node.text or "" for node in paragraph.findall(".//w:t", ns)]
                paragraphs.append("".join(parts))
            return "\n".join(paragraphs)[:MAX_EXTRACTED_CHARS]
        except (zipfile.BadZipFile, ET.ParseError, KeyError):
            raise ValueError("The DOCX file could not be read. Make sure it is a valid Word document.")
    if ext == ".pdf":
        if not data.startswith(b"%PDF-"):
            raise ValueError("The uploaded file does not appear to be a valid PDF.")
        try:
            from pypdf import PdfReader
        except ImportError:
            raise ValueError("PDF support needs pypdf. Run: python -m pip install -r requirements.txt")
        try:
            reader = PdfReader(io.BytesIO(data), strict=True)
            if len(reader.pages) > 100:
                raise ValueError("PDF files are limited to 100 pages.")
            parts = []
            total = 0
            for page in reader.pages:
                part = page.extract_text() or ""
                total += len(part)
                if total > MAX_EXTRACTED_CHARS:
                    raise ValueError("The extracted PDF text exceeds the 500,000-character limit.")
                parts.append(part)
            return "\n".join(parts)
        except ValueError:
            raise
        except Exception:
            raise ValueError("The PDF could not be read. It may be damaged, encrypted or image-only.")
    raise ValueError("Unsupported file type.")

def scan_uploaded_file(filename: str, data: bytes, destination: str, purpose: str):
    content = extract_uploaded_text(filename, data)
    if not content.strip():
        raise ValueError("No readable text was found. Scanned-image PDFs need OCR, which this version does not include.")
    matches = detect(content)
    score, level, factors = assess(matches, destination, purpose)
    action, reason = decide(matches, destination, level)
    request_id = str(uuid.uuid4())[:8]
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(), "request_id": request_id,
        "scan_type": "FILE", "file_type": Path(filename).suffix.lower().lstrip("."),
        "destination": destination, "action": action, "risk_level": level,
        "risk_score": score, "categories": sorted({m["rule_id"] for m in matches}),
        "detection_count": len(matches), "reason": reason
    }
    with AUDIT_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event) + "\n")
    return {
        "request_id": request_id, "file_type": Path(filename).suffix.lower().lstrip("."),
        "status": action, "action": action, "reason": reason,
        "risk_score": score, "risk_level": level, "risk_factors": factors,
        "detections": matches, "detection_count": len(matches),
        "sanitized_text": sanitize(content, matches),
        "characters_scanned": len(content), "destination": destination
    }

def inspect(payload):
    content = payload.get("content", "")
    destination = payload.get("destination", "unknown")
    purpose = payload.get("purpose", "general")
    if not isinstance(content, str) or not content.strip():
        raise ValueError("Please enter content to inspect.")
    if len(content) > 20000:
        raise ValueError("Content is limited to 20,000 characters in this prototype.")
    matches = detect(content)
    score, level, factors = assess(matches, destination, purpose)
    action, reason = decide(matches, destination, level)
    safe_content = sanitize(content, matches) if action == "SANITIZE" else None
    if action == "REQUIRE_APPROVAL":
        safe_content = sanitize(content, matches)
    request_id = str(uuid.uuid4())[:8]
    response = {
        "request_id": request_id, "status": action, "action": action,
        "reason": reason, "risk_score": score, "risk_level": level,
        "risk_factors": factors, "detections": matches,
        "detection_count": len(matches), "safe_content": safe_content,
        "destination": destination, "purpose": purpose
    }
    # Privacy-preserving audit: never store raw submitted content or matched values.
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "request_id": request_id, "destination": destination,
        "action": action, "risk_level": level, "risk_score": score,
        "categories": sorted({m["rule_id"] for m in matches}),
        "detection_count": len(matches), "reason": reason
    }
    with AUDIT_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event) + "\n")
    return response

class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, content_type="application/json; charset=utf-8"):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            self._send(200, (STATIC / "index.html").read_bytes(), "text/html; charset=utf-8")
        elif path == "/api/health":
            self._send(200, json.dumps({"status":"ok","app":"PII Guardian"}))
        elif path == "/api/audit":
            events = []
            if AUDIT_FILE.exists():
                for line in AUDIT_FILE.read_text(encoding="utf-8").splitlines()[-50:]:
                    try: events.append(json.loads(line))
                    except json.JSONDecodeError: pass
            self._send(200, json.dumps({"events": events}))
        else:
            self._send(404, json.dumps({"error":"Not found"}))

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > MAX_UPLOAD_BYTES + 100_000:
                raise ValueError("Request is empty or exceeds the 5 MB file limit.")
            raw = self.rfile.read(length)
            if path == "/api/scan-file":
                content_type = self.headers.get("Content-Type", "")
                if not content_type.lower().startswith("multipart/form-data"):
                    raise ValueError("Please upload a file using the file picker.")
                message = BytesParser(policy=email_policy).parsebytes(
                    (f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n").encode() + raw
                )
                uploaded = None
                fields = {}
                for part in message.iter_parts():
                    field = part.get_param("name", header="content-disposition")
                    filename = part.get_filename()
                    payload = part.get_payload(decode=True) or b""
                    if filename:
                        uploaded = (Path(filename).name, payload)
                    elif field:
                        fields[field] = payload.decode("utf-8", "replace")
                if not uploaded:
                    raise ValueError("Choose a file before starting the scan.")
                result = scan_uploaded_file(uploaded[0], uploaded[1], fields.get("destination", "unknown"), fields.get("purpose", "general"))
                return self._send(200, json.dumps(result))
            if path == "/api/inspect":
                payload = json.loads(raw or b"{}")
                result = inspect(payload)
                return self._send(200, json.dumps(result))
            return self._send(404, json.dumps({"error":"Not found"}))
        except (ValueError, json.JSONDecodeError) as exc:
            self._send(400, json.dumps({"error": str(exc)}))
        except Exception:
            self._send(500, json.dumps({"error":"Unexpected server error."}))

    def log_message(self, *_):
        pass

if __name__ == "__main__":
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8000"))
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"PII Guardian running on {host}:{port}")
    print("Press Ctrl+C to stop.")
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()
