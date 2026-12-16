# pii-shield

A **PII redaction gateway for LLM traffic**, written in Rust. It sits between your apps and the model, strips personal data out of prompts **before they leave your network**, then puts the real values back into the reply. The model never sees the data, but the user and your tools still get a complete answer.

```
app ──► pii-shield ──────────────────────────────► LLM (OpenAI, DeepSeek, llm-router...)
        "Email asha.patel@example.com,            "Email [EMAIL_1], she's on [PHONE_1],
         she's on 07700 900101,                     card [CARD_1]"
         card 4111 1111 1111 1111"
app ◄── pii-shield ◄───────────────────────────── "I'll email [EMAIL_1] now"
        "I'll email asha.patel@example.com now"    tool_call send_email(to="[EMAIL_1]")
        tool_call send_email(to="asha.patel@example.com")
```

## Why
Hospitality, healthcare and professional-services clients want AI, but they can't send guest or customer data to a US model provider without thinking hard about **UK GDPR**. pii-shield makes "the model never saw the personal data" true by default, and it keeps an audit trail that proves it.

## What it detects
| Kind | Notes |
|---|---|
| `EMAIL` | |
| `PHONE` | UK mobiles and landlines, `+44` forms |
| `CARD` | 13–19 digits, **Luhn-validated** (order numbers don't trigger it) |
| `IBAN` | **mod-97 validated** |
| `NI_NUMBER` | UK National Insurance format rules |
| `POSTCODE` | UK |
| `IP` | IPv4 |
| `SECRET` | OpenAI/Anthropic/AWS/GitHub/Slack/Google keys. **Blocks the request** by default instead of redacting it |
| `NAME` | "Mr/Mrs/Dr Name", plus your own list (staff, VIP guests, clients) |
| custom | your own regex, e.g. booking references |

Overlapping matches are resolved by priority, then length. An allowlist covers public business details that are fine to send.

## Modes
- **`token`** (default): reversible `[EMAIL_1]` placeholders, **restored in the reply and in tool-call arguments**, so an agent's `send_email` tool gets the real address. The same value gets the same token within a request.
- **`mask`**: `[EMAIL]`, irreversible.
- **`hash`**: `[EMAIL:3f9a1c2e]`, a salted SHA-256 that's irreversible but consistent across requests, so analytics can still count unique customers.

## Run
```bash
cargo build --release
./target/release/pii-shield serve -c pii-shield.yaml     # OpenAI-compatible proxy on :8090
```
Point any OpenAI SDK at it:
```python
client = OpenAI(base_url="http://localhost:8090/v1", api_key="...")
```
It also works as a CLI for files and logs:
```bash
pii-shield scan guest-export.csv          # list PII found (values masked), exit 1 if any
pii-shield redact support-tickets.txt > safe.txt
cat app.log | pii-shield redact - --mode hash
```

## API
| | |
|---|---|
| `POST /v1/chat/completions` | redact → forward → restore. Response headers: `x-pii-redacted: 3`, `x-pii-kinds: CARD,EMAIL,PHONE` |
| `POST /v1/redact` | `{"text": "..."}` → redacted text + counts |
| `GET /metrics` | Prometheus counters: requests, blocked, redactions per kind |
| `GET /health` | |

## Tests
`cargo test` runs the unit tests for every detector (including checksum false-positive cases), the token round-trip, and **an end-to-end test with a fake upstream LLM that records exactly what it received**. It asserts that no email, phone number or card number reached the upstream, and that the reply and tool-call arguments were restored.

## Use with the rest of the stack
`app → pii-shield → llm-router → any provider`, with traces going to `llm-observability`. Point `upstream.base_url` at the router.

## Limitations
- Regex and checksum based: fast, explainable and deterministic, but it won't catch unlisted names in free text ("my friend Sarah"). The natural next step is an optional NER model.
- No streaming yet.
- Token mode relies on the model copying placeholders verbatim. That works reliably in practice, but a model that rewrites `[EMAIL_1]` won't get it restored.

## Part of
`hospitality-demo-agent` · `llm-eval-harness` · `llm-redteam` · `llm-router` · `llm-observability` · **`pii-shield`**

MIT licence.
