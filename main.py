from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel
import re

app = FastAPI()

API_KEY = "my-secret-key"   # you will use this key in GUVI

class HoneypotRequest(BaseModel):
    message: str

@app.post("/honeypot")
def honeypot(
    data: HoneypotRequest,
    x_api_key: str = Header(None)
):
    # API Key check
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API Key")

    msg = data.message.lower()

    scam_words = ["upi", "otp", "bank", "urgent", "lottery", "prize"]
    is_scam = any(word in msg for word in scam_words)

    bank_accounts = re.findall(r"\b\d{9,18}\b", msg)
    upi_ids = re.findall(r"[a-zA-Z0-9.\-_]{2,}@[a-zA-Z]{2,}", msg)
    links = re.findall(r"https?://\S+", msg)

    return {
        "is_scam": is_scam,
        "scam_type": "UPI Fraud" if is_scam else "Not a Scam",
        "extracted_intelligence": {
            "bank_accounts": bank_accounts,
            "upi_ids": upi_ids,
            "phishing_links": links
        },
        "confidence_score": 0.9 if is_scam else 0.2
    }
