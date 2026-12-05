
import json
import requests

from config import (
    OPENAI_API_KEY,
    OPENAI_MODEL,
    OPENAI_TIMEOUT
)


API_URL = "https://api.openai.com/v1/responses"


def extract_json(text):
    """Extract JSON safely from the model response."""
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        start = text.find("{")
        end = text.rfind("}")

        if start != -1 and end > start:
            try:
                return json.loads(text[start:end + 1])
            except json.JSONDecodeError:
                pass

    return None


def analyze_with_ai(scan_data):
    """Analyze URL scan results using the OpenAI Responses API."""

    if not OPENAI_API_KEY or OPENAI_API_KEY == "PASTE_YOUR_OPENAI_API_KEY_HERE":
        return {
            "success": False,
            "error": "OpenAI API key is missing."
        }

    instructions = """
You are SHERU GOD VERIFIER, a defensive URL security analyst.

Analyze only the supplied scan evidence.

Do not claim that a URL is definitely malicious without evidence.
Do not invent reputation checks, detections, or scan results.

Return ONLY valid JSON using this structure:

{
  "risk_score": 0,
  "risk_level": "SAFE",
  "summary": "Short explanation",
  "threats": [],
  "recommendations": [],
  "confidence": "LOW",
  "verified_detection": false
}

Risk score must be between 0 and 100.
Risk levels: SAFE, LOWRISK, MODERATE, HIGHRISK, MALICIOUS.
Missing evidence must be treated as unknown.
"""

    payload = {
        "model": OPENAI_MODEL,
        "instructions": instructions,
        "input": json.dumps(scan_data, default=str),
        "store": False
    }

    headers = {
        "Authorization": f"Bearer {OPENAI_API_KEY}",
        "Content-Type": "application/json"
    }

    try:
        response = requests.post(
            API_URL,
            headers=headers,
            json=payload,
            timeout=OPENAI_TIMEOUT
        )

        if response.status_code != 200:
            return {
                "success": False,
                "error": f"OpenAI API error {response.status_code}: "
                         f"{response.text[:500]}"
            }

        result = response.json()

        output_text = ""

        for item in result.get("output", []):
            if item.get("type") == "message":
                for content in item.get("content", []):
                    if content.get("type") == "output_text":
                        output_text += content.get("text", "")

        if not output_text:
            return {
                "success": False,
                "error": "The AI returned an empty response."
            }

        analysis = extract_json(output_text)

        if not isinstance(analysis, dict):
            return {
                "success": False,
                "error": "Could not parse AI analysis."
            }

        score = analysis.get("risk_score", 0)

        if isinstance(score, bool) or not isinstance(score, (int, float)):
            score = 0

        score = max(0, min(100, int(score)))

        if score <= 19:
            level = "SAFE"
        elif score <= 39:
            level = "LOWRISK"
        elif score <= 59:
            level = "MODERATE"
        elif score <= 79:
            level = "HIGHRISK"
        else:
            level = "MALICIOUS"

        analysis["risk_score"] = score
        analysis["risk_level"] = level
        analysis["verified_detection"] = False
        analysis["analysis_source"] = "OPENAI_API"

        return analysis

    except requests.exceptions.Timeout:
        return {
            "success": False,
            "error": "OpenAI request timed out."
        }

    except requests.exceptions.RequestException as error:
        return {
            "success": False,
            "error": f"Network error: {error}"
        }

    except Exception as error:
        return {
            "success": False,
            "error": f"Unexpected error: {error}"
            }
        
