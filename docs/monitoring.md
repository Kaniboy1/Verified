# Monitoring (ticket E4)

A timer runs `python -m verified.monitor` every 5 minutes. It checks:

| Check | Fails when |
| --- | --- |
| health | either service's `/health` does not answer 200 |
| disk | the disk is 85% full or more |
| backup | the newest nightly backup is older than 26 hours, or none exists |
| errors | more than 20 error lines from the services in the last 10 minutes |

A failing check sends one alert, repeats every 6 hours while it keeps failing, and sends one "recovered" note when it clears. Every alert is also appended to `/var/log/verified-alerts.log`, so nothing is lost if email is not set up.

## Email
Set these in `/etc/verified-monitor.env` (root-only): `VERIFIED_ALERT_EMAIL` (who receives), `VERIFIED_ALERT_FROM`, `VERIFIED_SMTP_HOST`, `VERIFIED_SMTP_PORT` (default 587, STARTTLS), `VERIFIED_SMTP_USER`, `VERIFIED_SMTP_PASSWORD`. Without the first three, only the log file is written.

## Limits
This runs on the same server it watches, so if the whole server is down it cannot send anything. An outside check (an uptime service that calls the public health address) covers that and is worth adding once the official domain is chosen. The checks look at the service, not at whether answers are right; the spot-check codes in the deploy notes cover that.
