# CertWatch

SSL certificate and domain expiry monitoring. Database and login: Supabase project "Telegram Bot"
(tjvvxtrxmnxlyqiscykb, you can rename it in the dashboard). Hosting and Python: Railway.

## 1. Deploy
Put these files at the top level of a GitHub repo. In Railway: New Project > Deploy from GitHub repo.
Then open the service > Settings > Networking > Generate Domain.

## 2. Service > Variables, then redeploy
| Name | Where to get it |
|---|---|
| SUPABASE_SERVICE_ROLE_KEY | Supabase > Settings > API Keys (secret key). Never put it in config.js |
| BREVO_API_KEY | brevo.com > SMTP & API > API keys |
| ALERT_FROM_EMAIL | A sender you verified in Brevo |

Without these, the dashboard checks work but the public API and email alerts do not.
The alert job runs inside the app at 07:00 UTC. Run one replica.

Railway's Free plan puts idle apps to sleep, which stops that timer. On Free, also add a CRON_SECRET
variable and have Supabase Cron call GET /api/cron daily with `Authorization: Bearer <CRON_SECRET>`.

## 3. Supabase > Authentication
- URL Configuration: set Site URL to your Railway URL and add it to Redirect URLs.
- Emails > SMTP Settings: enter Brevo's SMTP details. The built-in sender only delivers to your
  own team's addresses, so other people cannot confirm their sign-up without this.

## Plans
Free 5 domains, Lite $10 (25), Exclusive $17 (unlimited). Enforced in the database.
## Payments (Selar)
1. On Selar create two products at $10 and $17 with "Lite" and "Exclusive" in their names.
2. Put their links in config.js.
3. In Railway add SELAR_WEBHOOK_SECRET: at least 24 random letters and numbers.
4. In Selar's Integrations > Zapier page, paste https://YOUR-APP/api/selar?token=YOUR_SECRET as the webhook URL.
5. Make a test purchase, then check Railway logs for "selar activated".

Selar's help page describes a Zapier address in that field. If it rejects yours, use a Zap: Selar New Sale >
Webhooks POST to the same URL (Zapier may need a paid plan for that).

Selar publishes no signature, so anyone who learns the URL could grant plans. Keep it private and compare the
payments table with your Selar sales. Each sale gives 31 days. Confirm that a renewal sends a new order ID.
Refunds and unmatched emails (matched = false) are handled by hand.

## API
Create a key on the API page. Send it as `Authorization: Bearer cw_...`
- POST /api/v1/domains  {"domain":"example.com"}  adds (if new) and checks
- GET /api/v1/domains  (optional ?domain=)
- DELETE /api/v1/domains?domain=example.com

## Limits to know
- The daily job checks the 100 least recently checked domains. Batch it further as you grow.
- No API rate limit beyond a 60 second recheck cooldown per domain.
- If the app is down at 07:00 UTC, that day's alert run is skipped.
