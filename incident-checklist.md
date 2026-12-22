[ ] Time noticed, who noticed, what was exposed (secret names, never values)
[ ] Accounts that hold secrets: passwords changed, 2FA on, unknown access removed
[ ] Logs exported from provider, backend and CI, with time range
[ ] For each exposed secret: new value created, old value revoked, time
[ ] For each exposed secret: old value tried once, rejection observed, time
[ ] Sessions: scope decided (named users / all), dry run reviewed, approved, run
[ ] Dependent jobs and webhooks: updated to new values, failed work rerun or resent
[ ] Support and affected users told what they will see
[ ] Code, CI variables and servers searched for old values: no matches
[ ] Follow-up: how the secret was exposed, and what prevents it next time
