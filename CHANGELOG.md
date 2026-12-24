# Changelog

## 0.2.0 (2026-12-08)

OSCAL output that a GRC tool can follow, not just parse:

- `oscal/assessment-plan.json` is written next to the results, and `import-ap` points to it instead of `#`. The plan lists the deployments in scope, the reviewed controls and the catalog. No system security plan exists for a scan, so `import-ssp` points to a scope note in the plan's back matter that says so.
- Each deployment is defined as a component in `local-definitions`, so observation subjects resolve. Before, they were UUIDs defined nowhere.
- Reviewed controls link to the NIST SP 800-53 Rev. 5 OSCAL catalog. Findings target the control's assessment objective (`ac-2_obj`), which is what `objective-id` refers to in that catalog; before, they targeted the control ID.
- A test checks that every reference in both files resolves.

## 0.1.1 (2026-12-07)

- GWA-03: when `store_prompts_in_spend_logs` is on and `general_settings.maximum_spend_logs_retention_period` is not set, a second (medium) finding says nothing deletes the stored prompts. LiteLLM's default for that setting is null, which leaves spend-log cleanup off.
- README: the tool has eleven checks, not ten.

## 0.1.0 (2026-11-11)

First release.

- Eleven checks for LiteLLM gateways (GWA-01 to GWA-11): plain-text credentials, master key, prompts in logs, keys in the gateway database, shared admin login, spend caps, image pinning, TLS verification, API docs, request size limits, and known high or critical LiteLLM advisories for the release in the image tag.
- GWA-11 recommends the lowest release that clears every listed advisory, not just the one that fixes the first match, and is NOT ASSESSED when the image tag doesn't name a version.
- Reads LiteLLM `config.yaml`, Docker Compose services running a LiteLLM image (including `env_file:` references) and `.env` files, combined per folder.
- Checks that need deployment files are reported as NOT ASSESSED when none are found, never as passed.
- Reviewed exceptions with a decision, reason, approver and expiry date; expired exceptions reopen the finding.
- Outputs: reviewer report, findings CSV, hashed evidence per deployment and OSCAL 1.1.2 assessment results; reproducible with `SOURCE_DATE_EPOCH`.
- `--fail-on` for CI gates and `--format json` for other tools.
