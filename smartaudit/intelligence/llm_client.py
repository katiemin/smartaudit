import json
import anthropic

MODEL = "claude-sonnet-4-20250514"
MAX_TOKENS = 4096


class LLMClient:
    def __init__(self, api_key: str):
        self.client = anthropic.Anthropic(api_key=api_key)
        self.calls_made = 0

    def call(self, system: str, user: str, max_tokens: int = MAX_TOKENS) -> str:
        """Synchronous call. Returns text content."""
        message = self.client.messages.create(
            model=MODEL,
            max_tokens=max_tokens,
            system=system,
            messages=[{"role": "user", "content": user}]
        )
        self.calls_made += 1
        return message.content[0].text

    def call_json(self, system: str, user: str, max_tokens: int = MAX_TOKENS) -> dict:
        """Call and parse JSON response. Raises ValueError if not valid JSON."""
        json_system = system + "\n\nYou MUST respond with valid JSON only. No preamble, no markdown fences, no explanation. Raw JSON only."
        raw = self.call(json_system, user, max_tokens)
        raw = raw.strip()
        if raw.startswith("```"):
            raw = raw.split("```")[1]
            if raw.startswith("json"):
                raw = raw[4:]
        raw = raw.strip()
        return json.loads(raw)
