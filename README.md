# NimbusPay — merchant payments platform

> ### ⚠️ This is a demo, not a real company or a real service
> **NimbusPay is a fictional payments startup.** This repository is a deliberately
> **vulnerable** sample app used to demonstrate [**AutoTriage**](https://github.com/rohanbatrain/autotriage),
> an autonomous security-triage agent. Every "vulnerability" here is planted on
> purpose so real scanners have something to find. **Nothing here is deployed, no
> real credentials exist, and none of this is production code.**

---

NimbusPay is a (pretend) payments API for onboarding merchants, evaluating
pricing rules, and importing settlement batches. It exists so you can watch a
security pipeline work end to end on a realistic-looking codebase.

## What happens on every pull request

When you open a PR against this repo, the [`security.yml`](.github/workflows/security.yml)
workflow runs [AutoTriage](https://github.com/rohanbatrain/autotriage) as a
single step:

```yaml
- uses: rohanbatrain/autotriage@main
  with:
    anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
    codeowners: "CODEOWNERS"
```

That one step:

1. **Scans** the repo with **Semgrep** (SAST), **Trivy** (SCA + IaC) and
   **Gitleaks** (secrets), and normalizes everything to one finding schema.
2. **Triages** each finding with an autonomous **Claude** agent — a verdict
   (true positive / false positive / needs human), a severity, a business
   impact, a confidence, an owner (from `CODEOWNERS`) and a proposed fix.
3. **Acts**: files tickets, drafts remediation PRs, and **escalates** anything
   below its confidence threshold to a human — it never auto-acts when unsure.
4. **Comments** the verdict table right here on the PR, and uploads the tickets
   and fix drafts as a run artifact.

If no API key is available (for example a pull request from a fork, which can't
read repository secrets), AutoTriage falls back to a deterministic offline
backend so the pipeline still produces a summary instead of a red build.

## What the latest run found

On [**PR #1**](https://github.com/rohanbatrain/nimbuspay-web/pull/1), a live run
triaged **46 findings** into **38 auto-drafted fix PRs**, **5 tickets**, and
**3 escalations** — and the escalations are the interesting part: the agent
auto-drafts fixes for the clear-cut issues (SQL injection, public-read buckets,
open SSH, vulnerable dependencies) at **90–97% confidence**, but escalates the
genuine judgment calls to a human — for example the **hardcoded credential**
(which must be *rotated*, not just deleted) and an S3 access-policy decision. It
acts where it is sure and asks for a human where it is not.

## The planted issues (what the agent should catch)

| Where | Issue | Class |
|---|---|---|
| `services/payments/api.py` | SQL injection, command injection, `eval()` on input, `pickle.loads`, MD5 password hash, hardcoded AWS key, Flask `debug=True` | SAST / secret |
| `requirements.txt` | `requests` / `PyYAML` / `Flask` pinned to versions with known CVEs | SCA |
| `infra/main.tf` | public-read S3 bucket, no encryption, SSH open to `0.0.0.0/0` | IaC |
| `services/payments/api.py` (bait) | a documentation SQL string and the AWS docs placeholder key — **not** real issues | false positives |

The last row is the interesting part: a good triage agent must **suppress** the
two benign matches instead of filing noise, and that is exactly what the eval
harness in the AutoTriage repo measures.

## Layout

```
services/payments/api.py   # the payments API (planted SAST issues + a secret)
requirements.txt           # vulnerable dependencies (SCA)
infra/main.tf              # insecure Terraform (IaC)
CODEOWNERS                 # who owns what — used for owner assignment
.github/workflows/         # the AutoTriage pipeline
```
