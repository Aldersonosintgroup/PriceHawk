# PriceHawk

**Universal Price Manipulation Vulnerability Scanner**

Created by Sebastian Alderson and Evelyn — Alderson OSINT Group LLC | CAGE 14AE3

---

PriceHawk finds price manipulation vulnerabilities — business logic flaws where a server trusts client-supplied monetary values. This is the class of vulnerability that has produced high-value bug bounty payouts against airlines, ticketing platforms, and e-commerce sites.

It ships as a **Burp Suite extension** (active scanner + UI tab) and a **standalone CLI tool**.

---

## Quickstart — 60 seconds to first result

```bash
git clone https://github.com/Aldersonosintgroup/PriceHawk
cd PriceHawk
pip install -r requirements.txt

python price_hawk.py https://target.com/api/checkout \
    --method POST \
    --data '{"price":29.99,"quantity":1,"currency":"USD"}' \
    --header "Authorization: Bearer <your_token>"
```

Results print to the terminal. Reports saved to `reports/`.

> **Find the right request:** In Burp, look for `POST /api/checkout`, `/api/orders`, or `/cart/update` — the one with a price or amount field in the body. That's your target.

---

## What It Tests

| Category | Description |
|---|---|
| Negative values | `price=-1`, `amount=-0.01` |
| Zero price | `price=0` — free checkout bypass |
| Integer overflow | `quantity=2147483648` (2^31 wraps to negative on 32-bit backends) |
| Type confusion | `price="free"`, `price=null`, `price=false` |
| Currency confusion | `currency=USD` → `currency=JPY` (same number, ~150x cheaper) |
| Coupon / discount abuse | `discount=-100`, `discount=9999999`, `discount_percent=100` |
| Negative quantity | `quantity=-1` produces negative line total |
| **GraphQL variables** | Detects and mutates price fields in GraphQL `variables` |
| **JWT claim tampering** | Tests price claims in JWT payloads with invalid signatures |
| **Mass assignment** | Injects `total_override`, `admin_price`, `is_free`, and 11 more |
| **Race conditions** | Fires up to 50 simultaneous requests to detect TOCTOU bugs |

---

## Burp Suite Extension

### Setup (one time)

1. Download Jython standalone JAR (2.7.3):
   `https://search.maven.org/remotecontent?filepath=org/python/jython-standalone/2.7.3/jython-standalone-2.7.3.jar`

2. In Burp: **Extensions → Options → Python Environment** → select the JAR

3. **Extensions → Add → Extension type: Python** → select `pricehawk_burp.py`

The **PriceHawk** tab appears in the Burp top menu bar.

### Scanner Tab

Paste any checkout or order endpoint URL + body, click **Scan for Price Manipulation**. Findings appear in the table with severity, test ID, parameter name, injected value, and full detail.

Optional: enter an AI API key to enable AI-assisted analysis of ambiguous responses.

### Race Condition Tab

Paste the checkout/coupon-redemption request, set thread count (2–50), click **Fire Race Condition Test**. All threads release simultaneously. The analysis panel reports:

- How many threads returned a success indicator
- Average response time per thread
- Verdict: `LIKELY RACE CONDITION` if more than one thread succeeded

### Right-Click Integration

Right-click any request in **Proxy → HTTP History**, **Target → Site Map**, or **Repeater** → **PriceHawk: Scan Request**. Findings go directly to **Target → Issues**.

### BChecks (Passive Scanning)

Import the five `.bcheck` files from the `bchecks/` folder via **Extensions → BChecks → Import**. These run automatically in the background as you browse:

- `ph_negative_values.bcheck`
- `ph_zero_price.bcheck`
- `ph_integer_overflow.bcheck`
- `ph_currency_confusion.bcheck`
- `ph_coupon_abuse.bcheck`

---

## CLI Tool

### Install

```bash
pip install -r requirements.txt
```

### Usage

```bash
# Standard scan
python price_hawk.py https://target.com/api/checkout \
    --method POST \
    --data '{"ticket_id":1,"price":29.99,"quantity":1,"currency":"USD"}' \
    --header "Authorization: Bearer <token>" \
    --proxy http://127.0.0.1:8080

# Race condition attack (20 simultaneous threads)
python price_hawk.py https://target.com/api/checkout \
    --method POST \
    --data '{"coupon":"SAVE50","quantity":1}' \
    --race 20

# JWT claim tampering
python price_hawk.py https://target.com/api/orders \
    --method POST \
    --data '{"items":[{"id":1,"qty":1}]}' \
    --header "Authorization: Bearer eyJ..." \
    --jwt

# Mass assignment probing
python price_hawk.py https://target.com/api/checkout \
    --method POST \
    --data '{"price":99.99}' \
    --mass-assign

# Full elite scan (everything at once)
python price_hawk.py https://target.com/api/checkout \
    --method POST \
    --data '{"price":99.99,"currency":"USD"}' \
    --race 20 --jwt --mass-assign \
    --format all
```

### CLI Options

| Flag | Description |
|---|---|
| `--method`, `-X` | HTTP method (default: POST) |
| `--data`, `-d` | Request body — JSON or form-encoded |
| `--header`, `-H` | Extra header, repeatable: `"Name: Value"` |
| `--cookie`, `-b` | Cookie, repeatable: `"name=value"` |
| `--proxy` | Route through Burp: `http://127.0.0.1:8080` |
| `--race N` | Race condition test with N threads |
| `--jwt` | JWT claim tamper test |
| `--mass-assign` | Mass assignment probe |
| `--ai-key KEY` | AI API key for assisted analysis |
| `--format` | `html`, `markdown`, `json`, or `all` (default: all) |
| `--output`, `-o` | Output file path |
| `--delay` | ms between standard test requests (default: 300) |
| `--list-tests` | Print generated test cases and exit |
| `--skip-standard` | Skip standard scan, use with `--race`/`--jwt`/`--mass-assign` |

Reports are saved to `reports/` by default.

---

## Which Request to Target

The most valuable target is the request that **sets the price**, not the one that submits card details. Look in **Proxy → HTTP History** for:

```
POST /api/orders
POST /api/checkout
POST /cart/update
POST /registrations
POST /tickets/reserve
POST /api/purchase
```

The body will look like:

```json
{
  "ticket_id": 123,
  "quantity": 2,
  "price": 25.00,
  "currency": "USD"
}
```

---

## Reading Results

| Severity | Meaning |
|---|---|
| **Critical** | Zero price accepted, JWT signature not validated |
| **High** | Negative value, overflow, or mass assignment field accepted |
| **Medium** | Type confusion or unexpected value not rejected |
| **Confirmed** | Success indicator appeared directly in the manipulated response |
| **Tentative** | Server did not reject — manual verification required |

---

## Platform Support

PriceHawk fingerprints the target and notes the detected platform in scan output:

Stripe · Shopify · WooCommerce · Braintree · PayPal · Square · Ticketbud · Eventbrite · Ticketmaster · Adyen

---

## Docker

```bash
# Build
docker build -t pricehawk .

# Run a scan
docker run --rm -v $(pwd)/reports:/reports pricehawk \
  https://target.com/api/checkout \
  --method POST \
  --data '{"price":29.99,"quantity":1,"currency":"USD"}' \
  --format all

# Race condition test
docker run --rm -v $(pwd)/reports:/reports pricehawk \
  https://target.com/api/checkout \
  --method POST \
  --data '{"coupon":"SAVE50"}' \
  --race 20

# With docker compose
docker compose run pricehawk https://target.com/api/checkout \
  --method POST --data '{"price":29.99}' --format all
```

---

## GitHub Actions (CI/CD Integration)

Add PriceHawk to your pipeline to catch price manipulation regressions before they ship.

**Manual trigger:** Go to Actions → PriceHawk Price Manipulation Scan → Run workflow → enter target URL and request body.

**Scheduled:** Runs daily at 06:00 UTC automatically.

**Setup:**
1. Add `PRICEHAWK_TARGET_URL` and `PRICEHAWK_REQUEST_BODY` to your repo's **Variables** (Settings → Secrets and variables → Variables)
2. Add `PRICEHAWK_AUTH_HEADER` to **Secrets** if your endpoint needs auth
3. Set `fail_on_critical: true` to block deploys when Critical findings are detected

Reports are saved as workflow artifacts for 30 days. A summary table appears directly in the Actions run view.

---

## Legal

Only test applications you are **authorized to test**. Check for a bug bounty program (HackerOne, Bugcrowd, Intigriti) or obtain written permission before scanning. PriceHawk is a detection and proof-of-concept tool — it does not complete purchases or submit payment data.

---

## License

MIT License — Copyright (c) 2026 Sebastian Alderson and Evelyn, Alderson OSINT Group LLC

See [LICENSE](LICENSE) for full text.
