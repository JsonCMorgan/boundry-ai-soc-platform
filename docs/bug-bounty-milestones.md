# Bug bounty milestones (public when earned)

**Purpose:** Recruiter-safe proof of bug bounty progress. Add a row only when the milestone is true. No live program names, payloads, or confidential report text.

**Visibility:** This file may be merged to public `main` when it contains real entries. Keep [bug-bounty-crash-course.md](bug-bounty-crash-course.md) and [bug-bounty-field-guide.md](bug-bounty-field-guide.md) local or on a private branch unless you explicitly want the full curriculum on GitHub.

| Date (local) | Milestone | Evidence (link or one line) |
| --- | --- | --- |
| | Example: Completed PortSwigger Access control (Apprentice) | Academy profile or screenshot |
| | Example: First Intigriti submission triaged | Platform status only, no bug detail |
| | Example: Sanitized lab write-up published | Link to juice-shop-lab ticket or blog |

**Template for a future standalone write-up**

```markdown
## Title
[Synthetic or disclosure-approved target] — [bug class] lab write-up

## What I practiced
One paragraph: feature tested, tool (Burp Repeater), class (e.g. IDOR).

## Impact (lab)
What an attacker would gain in this lab environment only.

## Fix idea
One line, server-side check or encoding.

## Tools
Burp Suite Community, PortSwigger Web Security Academy lab ID: _____
```