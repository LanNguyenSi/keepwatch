# Report failed systemd units

On one of our servers three systemd units have been in the state "failed": certbot.service, apt-news.service and esm-cache.service. keepwatch did not say anything about them. A failed certbot run means that certificates will expire some weeks later, so we want to hear about it when it happens.

- `keepwatch check` reports systemd units that are in the state "failed".
- Each failed unit is named, so that a newly failed unit shows up as a change and `check --notify` tells us about it.
- When a unit is no longer failed, the next run shows it as fixed.
- A unit that we do not care about (apt-news.service for example) can be excepted with a reason, like the subjects of other checks.
- The check works without configuration after an upgrade.
- If systemctl cannot answer, the check must not pass.
- It works on Ubuntu 22.04 and 24.04.
- keepwatch only reads: it does not restart or reset units.
- The watch daemon does not change.
