# Bug bounty crash course and 90-day path

**Who:** Jason (personal study, Intigriti with Roy).  
**Time budget:** 6 to 10 focused hours per week, beside Security+ and Boundry.  
**Primary lab:** Windows 11 PC, Kali in VirtualBox, Burp Suite Community.  
**Companion doc:** [bug-bounty-field-guide.md](bug-bounty-field-guide.md) (setup, rules, report template).  
**What this is not:** A promise of income, a Boundry client procedure, or a repo of scan commands for live targets.

A **bug bounty** is a company's published offer to pay researchers who find security flaws in named systems, under named rules. **Income** at the start is sparse. Most beginners need on the order of **40 to 80 hours** of labs plus focused time on **one** program before a first **paid** report. Duplicates and **informative** closes are normal. This plan optimizes for **skill**, **first valid submission**, then payouts.

## How your assistant works in chat

Use me as tutor, researcher, and report coach. I follow [tutor-professor voice](.cursor/rules/tutor-professor-voice.mdc): define terms before jargon.

| Session type | You bring | I do |
| --- | --- | --- |
| Week plan | Hours available, phase from this doc | One focused block list |
| Concept | "What is IDOR?" | Short answer, analogy, PortSwigger pointer |
| Lab stuck | Lab name, what you tried | Hints, not full solution paste |
| Live hunt | Program URL, in-scope hosts, rate limit | Class-specific checklist, Repeater discipline |
| Report | Redacted request/response, impact | Intigriti-shaped draft from field guide template |

**Gates I will enforce**

1. No live-target steps until you name an open program and paste scope limits.
2. No automated scan recipes for company assets in chat.
3. Security+ and Boundry client work stay higher priority unless you say otherwise.

## CyberFlow videos (what to steal, what to skip)

| Video | Take | Skip |
| --- | --- | --- |
| [The Best Way to Learn Bug Bounty Hunting](https://youtu.be/1ve-YrLOE7E) | Book + PortSwigger + OWASP patterns; tools do not replace thinking; Jason Haddix for workflow later | CyberFlow Academy pitch |
| [How To Learn Bug Bounty Hunting (2026)](https://www.youtube.com/watch?v=1F0mEkfxlaM) | IDOR, XSS, broken auth, Burp; small programs; disclosed reports | "Skip certifications"; course ad at end |

**Book (parallel reading):** *Real-World Bug Hunting* by Peter Yaworski. Target **one to two chapters per week** in Phases A and B. Do not wait until the book is finished to open PortSwigger.

**Better gate than "do not touch HackerOne":** Finish PortSwigger **Access control** and **Cross-site scripting** Apprentice labs, plus Intigriti **2FA** and identity check, before the first in-scope request on a company program.

## Daily lab habit (PC)

1. Start Kali VM from VirtualBox snapshot `burp-ready` (or `clean-install` if you rolled back).
2. Burp Suite Community, temporary project.
3. **Proxy**, **Intercept**, turn **Intercept off** for browsing.
4. **Proxy**, **Intercept**, **Open browser** (preferred on your PC; skips broken FoxyProxy detours in Firefox).
5. Exercise (lab or in-scope map). Watch **HTTP history** and **Repeater**.
6. Dated lines in `~/bounty/PROGRAM/notes.md` or program folder on the host.

VirtualBox snapshots: **`clean-install`** after `apt full-upgrade`; **`burp-ready`** after Burp Open browser shows `example.com` in HTTP history.

## 90-day curriculum

Security+ remains primary. Bounty work is **two or three evenings plus one longer block** per week.

### Phase A, Foundations (weeks 1 to 3, about 18 to 24 hours)

**Goal:** Read HTTP in Burp without guessing.

| Week | Hours | Tasks |
| --- | --- | --- |
| 1 | 6 to 8 | [MDN Web Security](https://developer.mozilla.org/en-US/docs/Web/Security) (HTTP, cookies, sessions). Burp: HTTP history, Repeater, Target scope. PortSwigger: skim **SQL injection** and **Authentication** topic intros only. |
| 2 | 6 to 8 | PortSwigger **Access control**, all **Apprentice** labs. Yaworski: access control or IDOR chapter. Five reports from [TOPIDOR.md](https://github.com/reddelexc/hackerone-reports/tree/master/docs/tops_by_bug_type). |
| 3 | 6 to 8 | PortSwigger **Cross-site scripting**, Apprentice labs. Intigriti: **2FA**, **@intigriti.me**, **ID verification**. No live company traffic yet. |

**Exit test:** Explain **IDOR** and **reflected XSS** in plain English. Show one solved PortSwigger lab replayed in Repeater.

### Phase B, Pattern depth (weeks 4 to 6, about 18 to 24 hours)

**Goal:** Practitioner labs plus report muscle.

| Week | Hours | Tasks |
| --- | --- | --- |
| 4 | 6 to 8 | PortSwigger access control **Practitioner** labs. Write a practice report for a solved lab using the field guide template. |
| 5 | 6 to 8 | PortSwigger XSS **Practitioner** (timebox if needed). Yaworski: injection or XSS chapter. |
| 6 | 6 to 8 | PortSwigger **Authentication**, Apprentice plus two Practitioner labs. Optional: watch [1ve-YrLOE7E](https://youtu.be/1ve-YrLOE7E) once for notes. |

**Exit test:** One complete report draft with raw request and response from a lab.

### Phase C, One program, one class (weeks 7 to 10, about 24 to 30 hours)

**Goal:** First **valid** submission (paid or strong informative), not a marquee critical.

**Program picker (Intigriti):** Status **Open**, **safe harbor**, cash bounties, scope fits one screen, modest report count or newer scope, triage under about 14 days when shown. Skip famous programs with huge duplicate rates for week 7.

| Week | Hours | Tasks |
| --- | --- | --- |
| 7 | 6 to 8 | Pick program. Copy scope, out-of-scope, rate limit, headers into `scope.md`. Burp **Match and Replace** per [Intigriti testing requirements](https://kb.intigriti.com/en/articles/5412984-understanding-testing-requirements). Manual browse only: login, signup, profile, APIs in HTTP history. |
| 8 to 9 | 12 to 16 | Hunt **IDOR only**. Two test accounts if allowed. One ID change per Repeater attempt. Log failures. |
| 10 | 6 to 8 | If impact: submit same day. Else: one week **reflected XSS** on same program, then reassess program fit. |

**Optional recon video (week 8 or 9, about 2 hours):** [Jason Haddix, TBHM v4 Recon](https://www.youtube.com/watch?v=p4JgIu1mceI), scope and asset tracking sections only. Defer full ASN and automation pipelines until after one manual class win.

### Phase D, Income habits (weeks 11 to 13, about 18 to 24 hours)

**Goal:** Second submission or retest. Improve signal on Intigriti.

- Hunt **broken authentication** (password reset, session) on the same or a new beginner-friendly program.
- Read ten disclosed reports in that class on Hacktivity or Intigriti.
- Track hours, submissions, outcomes. If three weeks with zero leads on a program, change program or bug class.

**Stretch after first paid or strong informative:** PortSwigger SQL injection Apprentice; [Web LLM attacks](https://portswigger.net/web-security/llm-attacks) and [Gandalf](https://gandalf.lakera.ai/) for AI programs.

## Concept cheat sheet

| Class | Plain meaning | Practice first | OWASP Top 10:2025 |
| --- | --- | --- | --- |
| IDOR | Server returns or changes a row by ID without checking ownership | PortSwigger access control | A01 Broken Access Control |
| XSS | Untrusted text runs as script in a browser | PortSwigger XSS | A05 Injection |
| Broken auth | Login, session, or reset lets you act as another user | PortSwigger authentication | A07 Authentication Failures |
| SQLi | Input changes a database query | PortSwigger SQL injection | A05 Injection |

Procedures stay in [PortSwigger Web Security Academy](https://portswigger.net/web-security) and the [OWASP WSTG](https://owasp.org/www-project-web-security-testing-guide/).

## YouTube and reading watchlist

**Core order**

1. [CyberFlow, Best Way to Learn](https://youtu.be/1ve-YrLOE7E)
2. [CyberFlow, Full Guide 2026](https://www.youtube.com/watch?v=1F0mEkfxlaM)
3. PortSwigger solution content for labs where you are stuck

**After first in-scope mapping week**

4. [Jason Haddix, TBHM v4 Recon](https://www.youtube.com/watch?v=p4JgIu1mceI)
5. [Jason Haddix, Recon Like an Adversary](https://www.youtube.com/watch?v=nGs8pWIj5k4) (optional)

**Ongoing:** [HackerOne Hacktivity](https://hackerone.com/hacktivity) and Intigriti disclosures for **report structure**, not copied attacks.

## Income and activity tracker

Copy this table into `~/bounty/tracker.md` or a spreadsheet. Update after every session.

```markdown
## Week of YYYY-MM-DD

| Date | Hours | Activity (lab / map / hunt / report) | Outcome |
| --- | --- | --- | --- |
| | | | |

## Submissions

| Date | Program | Class | Platform ref | Result (triaged / dup / informative / paid) | Payout |
| --- | --- | --- | --- | --- | --- |
| | | | | | |

## Cumulative

- Total hours:
- Labs completed (topic + level):
- Live submissions:
- Paid total:
```

## GitHub and portfolio visibility

**Jason rule (December 2026):** Full curriculum, weekly notes, and raw Burp logs stay **local** or on a **non-public** branch. Public GitHub gets **recruiter-relevant** wins only.

| Keep local or off public `main` | OK to publish when true |
| --- | --- |
| This crash course and field guide (unless you choose to merge) | Sanitized **lab write-up** on a synthetic target |
| Raw program notes and scope copies | **Milestone:** PortSwigger topic completed (screenshot or certificate link) |
| | **Milestone:** First Intigriti submission **triaged** (no confidential detail) |
| | **Disclosure-approved** redacted finding or [juice-shop-lab](https://github.com/JsonCMorgan/juice-shop-lab) style ticket |

Use [PORTFOLIO_STANDALONE.md](PORTFOLIO_STANDALONE.md): one story per artifact. No Boundry client data. When you earn a milestone, add a row to [bug-bounty-milestones.md](bug-bounty-milestones.md) and push that file (or a standalone lab ticket) only.

**Pull request [#13](https://github.com/JsonCMorgan/boundry-ai-soc-platform/pull/13):** Holds early field guide work. **Do not merge to public `main`** until you want study docs visible. Prefer keeping study files on this branch or local clone; merge only `bug-bounty-milestones.md` style updates when earned.

## Week 1 kickoff (do this next)

- [ ] VirtualBox snapshot **`burp-ready`** saved (Burp Open browser, `example.com` in HTTP history).
- [ ] Free PortSwigger Web Security Academy account.
- [ ] Complete first **Access control** Apprentice lab using **Open browser**.
- [ ] Intigriti: **2FA** on; **identity verification** submitted.
- [ ] Chat check-in: message **Week 1 check-in** with the lab name you finished or the step where you stuck.

## Assistant phrase cheat sheet

- **"Week N plan"** I return that week's table from this doc.
- **"Scope check"** Paste program URL; I ask for hosts and rate limit before test ideas.
- **"Report draft"** Paste redacted Burp export; I shape Intigriti fields.
- **"Recruiter milestone"** I draft a public-safe blurb for `bug-bounty-milestones.md`.