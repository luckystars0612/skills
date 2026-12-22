# Opendir investigation: HOST[.]TLD:PORT

| | |
|---|---|
| Source | hxxp://... |
| Collected (UTC) | first receipt to last receipt, from `journal.jsonl` |
| Tool | opengrab VERSION, command line(s) from the `run` events |
| Egress | direct / proxy type (no analyst IP here) |
| Coverage | N directories, N of N files, SIZE; N skipped, N failed |
| Integrity | `--verify` result and time; SHA-256 of `_meta/SHA256SUMS` |
| Handling | TLP:AMBER, contains malware / credentials / personal data |

## Urgent

Victims at risk now, still-valid access, recommended notification. "None identified" if so.

## Summary

Three to five sentences: what the server is, who it targets, how active, confidence.

## Findings

### 1. Title stating the fact

**VERIFIED / INFERRED**, confidence high / medium / low.
What it shows and why it matters.
Evidence: `raw/path` (SHA-256 `...`), line or offset.

## Attack chain

| Stage | What was observed | ATT&CK | Evidence |
|---|---|---|---|

## Timeline (UTC)

| Time | Event | Source of the time |
|---|---|---|

## Victims and targets

Organisation or sector, record count, data types, newest date, confirmed or only targeted.
No personal data or credential values.

## Attribution leads

| Identifier | Type | Where | Confidence |
|---|---|---|---|

## Indicators

### Attacker infrastructure (defanged)

| Indicator | Role | Evidence |
|---|---|---|

### Files

| SHA-256 | Name | What it is |
|---|---|---|

Full machine-readable candidates: `analysis/iocs.csv` (unreviewed, live values).

## Not collected and open questions

Skipped, failed and excluded items with reasons; hidden directories; what would settle the
remaining questions.

## Recommended next steps
