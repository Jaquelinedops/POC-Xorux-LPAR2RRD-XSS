# LPAR2RRD — Reflected Cross-Site Scripting (XSS) in Host Configuration Endpoint

> Security advisory for a vulnerability in Xorux LPAR2RRD, reported under
> coordinated disclosure and fixed by the vendor in version 8.08.

## Summary
LPAR2RRD reflects the `platform` request parameter into an HTML response
without output encoding, allowing a reflected Cross-Site Scripting (XSS)
attack. An attacker who gets a victim to open a crafted link can execute
arbitrary JavaScript in the victim's browser, in the application's origin.

## Affected versions
- LPAR2RRD 8.07 (and likely earlier versions)

## Patched version
- LPAR2RRD 8.08 — the vendor's release notes explicitly list a
  "Cross-Site Scripting (XSS) vulnerability fixed".

## Severity
Medium — CVSS v3.1 Base Score 6.1 (estimated)
Vector: `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`

> Note: the score assumes the endpoint can be reached without
> authentication. If authentication is required in the target
> configuration, the score is lower.

## Weakness
- CWE-79: Improper Neutralization of Input During Web Page Generation
  (Cross-Site Scripting)

## Affected component
- Endpoint: `lpar2rrd-cgi/hosts.sh`
- Backend: `bin/host_cfg.pl`
- Parameter: `platform`
- Trigger condition: `cmd=form` (activates the code path that reflects
  the `platform` value)

## Description
When `cmd=form` is set, the application reads the `platform` parameter
from the query string and writes it into an HTML attribute of the
response without any HTML encoding:

```perl
# bin/host_cfg.pl (reads the parameter)
my $platform = $PAR{platform};
```

```html
<!-- reflected into the response, unencoded -->
<table id="hosttable" class="cfgtree" data-platform="$platform">
```

Because no encoding function (for example `encode_entities` or
`escapeHTML`) is applied, a crafted `platform` value can break out of the
attribute context and introduce an event handler, causing attacker-
controlled JavaScript to run when the victim interacts with the element.

Full proof-of-concept details are withheld from this public advisory and
are available to the vendor and to CNAs on request.

## Impact
Execution of arbitrary JavaScript in the victim's browser under the
application's origin: session/token theft, actions performed on the
victim's behalf within the application, and UI manipulation.

## Remediation
Upgrade to LPAR2RRD 8.08 or later. Apply contextual output encoding to
user-controlled values reflected into HTML, and restrict access to the
management interface to trusted users.

## Disclosure timeline
- 2026-08-31 — Vulnerability reported to the vendor (Xorux)
- 2026-09-02 — Vendor confirmed the fix and released version 8.08
- 2026-09-02 — Fix acknowledged in the official release notes

## Credit
Discovered and reported by Jaqueline D.

## Evidence
- Link [Initial report to the vendor (redacted)](evidence/xss-report-to-vendor.pdf)
- Link [Vendor confirmation of the fix in 8.08 (redacted)](evidence/xss-vendor-confirmation.pdf)

## References
- Vendor release notes: https://lpar2rrd.com/note800.php
