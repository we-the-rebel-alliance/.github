# Security policy

This policy covers every repository of the we-the-rebel-alliance organisation that has no security policy of its own. It says how to report a vulnerability privately, what a reporter hears and when, and which releases receive a fix.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting. Open the repository's **Security** tab and choose **Report a vulnerability**, which opens a private advisory that only you and the maintainers see. Do not open a public issue, pull request or discussion for a vulnerability: it tells everyone before there is a fix. If you have no private route, open an issue that says only that you have a security report and asks for one, with no version, reproduction, impact or personal data.

Include:

- what you found, and the smallest reproduction you have;
- what an attacker gains, and who is affected;
- the version or commit you tested, and the deployment's settings where they matter.

A minimal reproduction with placeholder identities and synthetic data is enough. Never include a live token, a key or a person's data, and rotate any credential you believe was exposed.

## What you hear, and when

Every period is counted from the day the report reaches us.

- within 3 working days, we acknowledge the report;
- within 10 working days, we give it a severity and say whether it is in scope;
- by the fix target below, we ship a fix, or tell you why it takes longer and the date we now work to;
- when the fix ships, we publish the advisory and credit you, unless you prefer otherwise.

## The timetable for fixes

Every period is calendar days from the report. A fix is a release that holds it, not a merged change.

| Severity | What it means | We ship a fix within |
| --- | --- | --- |
| Critical | A person with no account can take over a host, read or change another tenant's data, reach a key, run code on a deployment's infrastructure, or change a release. | 7 days |
| High | The same harm, but the attacker needs an account, a grant or a step a person would notice. | 30 days |
| Medium | Harm stays inside one person's own workspace, or the report stops a host or a deployment working. | 90 days |
| Low | Hardening, or a flaw with no realistic attack path today. | 180 days |

A critical or high fix is cut as soon as it and its checks are ready, rather than waiting for the usual release. An older release is not patched: the fix is the newest release, and its notes name the advisory.

## Supported versions

Only the newest release of a repository is supported, and a fix ships in the next release. The default branch is not a release: a report against it is welcome, and a fix ships in the next release.

## Coordinated disclosure

We publish a GitHub security advisory with the fix, and in any case within 90 days of the report. It names the affected versions, the fix and the release that carries it, and it credits the reporter unless they ask us not to. If you plan to publish your own write-up, agree the date with us first.

## Scope

This policy covers the organisation's own code, images and releases. Another company's service is that company's to fix: we pass a report about it to the provider, and tell the reporter that we did.
