# Bug Bounty Field Guide

**Who this is for:** Jason, starting Intigriti with Roy. **Primary lab:** Windows 11 PC, Kali in VirtualBox. **Optional:** MacBook Air with UTM when traveling.
**Companion:** [bug-bounty-crash-course.md](bug-bounty-crash-course.md) (90-day path, assistant rules, GitHub visibility). Public milestones only: [bug-bounty-milestones.md](bug-bounty-milestones.md).
**Source:** Roy's draft, 1 December 2026, corrected for Intigriti and for your machines.
**Checked:** Kali VirtualBox image hash and UTM install page, December 2026.
**What this is not:** a Boundry product requirement, a client procedure, or a replacement for Security+ study.
**GitHub note:** Personal study doc. Prefer not merging full curriculum to public `main`; see crash course GitHub section.

A **bug bounty** is a published offer: a company names the systems you may test, sets the rules, and pays for a clear report of a real security flaw. A **program** is that offer on a platform such as Intigriti. **In scope** means the sites, apps, and APIs the program lists as allowed. **Out of scope** means everything else, including other subdomains of the same company. Testing out of scope is unauthorized access.

This guide gets the laptop running, then points the learning at labs. Test procedures for each bug class live in the [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/) and the [PortSwigger Web Security Academy](https://portswigger.net/web-security). This copy does not repeat them.

## What changed from Roy's draft

Read this before you follow a step. His methodology, class order, report shape, and resource list stay. The machine path and a few safety calls change.

1. **Virtual machine image.** Roy's draft starts from a VirtualBox or VMware prebuilt Kali image. Kali publishes those images for Intel processors (the `amd64` files). On an Apple-chip MacBook Air (M1 or later) they only run in slow emulation. Use [UTM](https://mac.getutm.app) in **Virtualize** mode and the Apple Silicon installer ISO below. An Intel MacBook Air uses the Intel installer ISO in the same UTM flow.
2. **Email alias.** The example `you+h1@wearehackerone.com` belongs to HackerOne. Intigriti gives every researcher an `@intigriti.me` address that forwards to the inbox used at signup. Many programs also require a header or User-Agent string printed on that program's page. Copy that string. Do not reuse a HackerOne alias on Intigriti.
3. **One person, one account.** Intigriti's researcher terms say the account is personal. You and Roy each register, each turn on two-factor authentication, and each keep your own password. Study together. File under the person who did the test, and read that program's rule on shared bounties before you collaborate on one report.
4. **No ready-to-run scan sheet.** Roy's Part 2 includes command lines for broad port sweeps, directory fuzzing, SQL-injection automation, known-vulnerability templates, DNS zone transfer, and code-search queries for keys. Those are easy to point at an out-of-scope host, and they often break a program's rate limit or its ban on automation. This copy names the phases and the labs. It does not include those commands.
5. **sqlmap and Metasploit.** Both ship with a full Kali install. Web bounty programs usually disallow them. Leave them unused unless the program you are on explicitly allows that tool.
6. **Test accounts.** Create two accounts (one as the attacker, one as the victim) only when the program allows you to sign up. Some programs issue the account themselves. When they require the Intigriti alias, sign up with your `@intigriti.me` address.
7. **Safe harbor is per program.** A **safe harbor** statement is the company's promise that it will not take legal action against you for testing that stays inside the rules. [disclose.io](https://disclose.io/) collects programs that use a common form of that promise. A listing there is a reason to read the policy. It is not permission by itself.
8. **Money figures.** Payout amounts in the case table are Roy's citations from the linked write-ups. Confirm the number on the linked page before you repeat it.
9. **Security+ still comes first.** Bug bounty practice sits beside the cert work. It does not replace it.

The OWASP category labels in Part 3 were checked against [OWASP Top 10:2025](https://owasp.org/Top10/2025/) and the [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/) on 2 December 2026. Quote the live page if you put a category ID in a report. Those pages move.

## How to use this guide

Master one bug class at a time. Read disclosed reports for it, drill it in a lab until the labs feel routine, then hunt that one class on one in-scope program.

Depth on one class beats a shallow pass across ten.

## Rules of engagement

These apply to every session.

- Test only assets listed as in scope on the program page you have open.
- Read the program policy before the session. Write down banned techniques, the rate limit, required headers, and whether they give you a test account.
- Use your own accounts. If a test shows another person's real data, stop. Do not read further, do not change it, do not keep a copy. Say so in the report.
- Stop and report once the impact is clear. Do not keep digging through an admin panel, an internal network, or a file system after you are in.
- Prefer programs whose policy includes a safe-harbor statement.
- Keep the finding private until the program allows disclosure.
- Automated tools run only when that program allows them, and only under the rate number they printed.

## Learning path

Work in this order.

1. Learn how the web carries identity. **HTTP** is the request and response language browsers and APIs use. A **cookie** is a small value the browser stores and sends back to that site. A **session** is the server's record of who you are after login, often tied to a cookie. The **same-origin policy** is the browser rule that a page from one site cannot freely read data from another site. Read the [MDN web security guide](https://developer.mozilla.org/en-US/docs/Web/Security).
2. Pick one bug class from Part 3. Read 10 to 20 disclosed reports for that class. [HackerOne Hacktivity](https://hackerone.com/hacktivity) is the live feed. Ranked lists by class are in [reddelexc/hackerone-reports](https://github.com/reddelexc/hackerone-reports/tree/master/docs/tops_by_bug_type) (`TOPIDOR.md`, `TOPXSS.md`, `TOPAUTH.md`, `TOPSQLI.md`). Note where the bug was found and how the reporter showed impact. Do not turn a report into a script you run on a live site.
3. Solve that class's labs on the PortSwigger Web Security Academy until they feel routine.
4. Choose one open Intigriti program with a safe-harbor statement, a scope you can read in one sitting, and enough features to practice the class. Map only what the scope lists (Part 2) before you test.
5. Hunt that class only. Log every request you try, including the ones that fail. Write the report the day you confirm impact (Part 5).
6. Repeat with the next class: IDOR, then XSS, then broken authentication, then SQL injection, then LLM prompt injection.

CyberFlow beginner overviews: [The Best Way to Learn Bug Bounty Hunting](https://youtu.be/1ve-YrLOE7E) (book, PortSwigger, OWASP mindset) and [Full Guide 2026](https://www.youtube.com/watch?v=1F0mEkfxlaM) (IDOR, XSS, broken auth, Burp). Neither installs Kali. Skip paid course ads. His "skip certifications" line does not apply to your Security+ plan. The full 90-day schedule lives in [bug-bounty-crash-course.md](bug-bounty-crash-course.md).

## Part 1: Setup

A working setup is a Kali virtual machine, traffic through Burp Suite, a few recon tools installed and idle, an Intigriti account, and a notes folder per program. Budget about two hours for the machine, then let the identity check run in the background.

A **virtual machine** (VM) is a computer that runs as software on your host. Kali stays inside it. Boundry client data and `app.db` stay outside it. Do not mount a shared folder from the Boundry MSSP project into the VM.

### Part 1A: Windows 11 and VirtualBox (primary lab)

This path matches the machine you built in December 2026: prebuilt Kali VirtualBox image, **SVM Mode** enabled in Gigabyte firmware, Burp **Open browser**.

#### 1. Prerequisites

- VirtualBox from [virtualbox.org](https://www.virtualbox.org/wiki/Downloads) (Windows hosts installer).
- 7-Zip from [7-zip.org](https://www.7-zip.org/) (64-bit Windows x64).
- About 70 GB free on the drive that holds `C:\VMs`.
- **Virtualization:** In Task Manager, Performance, CPU, **Virtualization** must read **Enabled**. If it reads Disabled, enable **SVM Mode** in UEFI (Gigabyte B450M DS3H: **M.I.T.** → Advanced Frequency Settings → Advanced CPU Core Settings → **SVM Mode** → Enabled, F10 save).

#### 2. Download and verify the Kali VirtualBox image

In PowerShell:

```powershell
New-Item -ItemType Directory -Force C:\VMs | Out-Null
cd C:\VMs
curl.exe -L -O --retry 10 --retry-all-errors --retry-delay 5 "https://cdimage.kali.org/current/kali-linux-2026.3-virtualbox-amd64.7z"
(Get-FileHash .\kali-linux-2026.3-virtualbox-amd64.7z -Algorithm SHA256).Hash
```

The hash must match (checked December 2026):

`84863C4FA46B2F1B29B152348583C6FB20F68F91971617C0D684E0EB163AAB6D`

#### 3. Extract and register the VM

Extract in place (folder must stay under `C:\VMs`):

```powershell
& "C:\Program Files\7-Zip\7z.exe" x "C:\VMs\kali-linux-2026.3-virtualbox-amd64.7z" -oC:\VMs\kali-linux-2026.3-virtualbox-amd64
```

In VirtualBox: **Open** (not Import Appliance). Select the `.vbox` file inside the extracted folder.

While powered off: **Settings** → System → Motherboard: **8192 MB** RAM. System → Processor: **2** CPUs (raise to 4 later if settings allow). Display: **128 MB** video, 3D acceleration **off**. Network: Adapter 1 **NAT**. No shared folders.

#### 4. First login and snapshots

Default login on the prebuilt image: `kali` / `kali`. Change it immediately:

```bash
passwd
sudo apt update && sudo apt full-upgrade -y
```

Reboot. VirtualBox **Machine** → **Take Snapshot** → name **`clean-install`**.

#### 5. Burp on Windows lab (use Open browser)

FoxyProxy in Kali Firefox failed on this setup. Use Burp's bundled browser instead.

1. Start **Burp Suite Community** (temporary project).
2. **Proxy** → **Intercept** → **Intercept is off**.
3. **Proxy** → **Intercept** → **Open browser**.
4. Visit `https://example.com`. Confirm the row appears under **Proxy** → **HTTP history**.
5. VirtualBox **Machine** → **Take Snapshot** → name **`burp-ready`**.

Learn **Repeater**, **Target** scope, and **Match and Replace** for Intigriti headers before live hunting. Optional Firefox proxy steps remain in section 8 below if you fix FoxyProxy later.

Official reference: [Kali import pre-made VirtualBox VM](https://www.kali.org/docs/virtualization/import-premade-virtualbox/).

### Part 1B: MacBook Air and UTM (optional travel laptop)

Use this when you are away from the Windows PC. The Apple-chip download does **not** work on the AMD Windows box.

You need about 70 GB free. The installer file is about 3.8 GB, and the virtual disk should be 64 GB. Plug the laptop in. A MacBook Air has no fan, and a VM warms it up.

#### 1. See which chip you have

Apple menu, About This Mac.

- **Apple chip** (M1, M2, M3, or M4). This is every MacBook Air from late 2020 onward. Download the ARM64 installer in the next section.
- **Intel.** Download the Intel installer instead. The UTM steps are the same.

Memory on that same screen decides the VM size:

| Mac memory | Give the VM | CPU cores |
| --- | --- | --- |
| 8 GB | 4 GB RAM | 2 |
| 16 GB | 6 GB RAM | 4 |
| 24 GB | 8 GB RAM | 4 |

Leave the rest for macOS. A VM that takes all the RAM makes the Mac swap and feel frozen.

### 2. Install UTM

Download the free app from [mac.getutm.app](https://mac.getutm.app). The Mac App Store copy is the same app with a price attached. UTM is the virtual-machine app [Kali documents for Apple-chip Macs](https://www.kali.org/docs/virtualization/install-utm-guest-vm/). That page was last updated 8 October 2026.

### 3. Download Kali 2026.3 and check the file

Get the installer from [kali.org/get-kali](https://www.kali.org/get-kali/), Installer Images.

- Apple chip: [kali-linux-2026.3-installer-arm64.iso](https://cdimage.kali.org/current/kali-linux-2026.3-installer-arm64.iso)
- Intel: [kali-linux-2026.3-installer-amd64.iso](https://cdimage.kali.org/current/kali-linux-2026.3-installer-amd64.iso)

Skip the prebuilt VMware and VirtualBox downloads. Those files on the current image list are `amd64` only.

In Terminal, from the folder that contains the ISO:

```bash
shasum -a 256 kali-linux-2026.3-installer-arm64.iso
```

Apple Silicon must print:

`c4a7f9bf3a0ff07c8263fe9e9b0edba0cc3d9b408f1d8f06c066df0afce23072`

Intel, for `kali-linux-2026.3-installer-amd64.iso`, must print:

`db9cbed33edb45727d16911813c2434fcd1419585007884153be22a03b30ec2f`

Those two lines are from [SHA256SUMS](https://cdimage.kali.org/current/SHA256SUMS) for Kali 2026.3, checked 2 December 2026. If the file does not match, delete it and download it again. If Kali has shipped a newer point release by the time you sit down, use the hash next to that newer file name on the same page.

### 4. Create the virtual machine

In UTM: Create a New Virtual Machine.

1. Choose **Virtualize**. Emulate is the slow path. Skip it.
2. Operating system: **Other**.
3. Boot ISO: the file you just checked.
4. Memory and CPU from the table above.
5. Disk: 64 GB.
6. Leave the network on the default NAT setting. The VM stays behind the Mac. Do not bridge it onto a network that has client machines or client data.
7. Skip the shared directory for now. You can add one later for notes. Do not point it at a Boundry client folder.
8. Name it `Kali Linux` and save.

### 5. Install through the serial console

Kali's UTM guide says current UTM boots this installer to a blank screen unless you add a serial console.

1. Select the VM, Edit, Devices, New, **Serial**.
2. Save, then start the VM.
3. If the window is still blank, set the display to the Serial device.
4. At the menu, choose **Install**.
5. Use the whole virtual disk, guided partitioning.
6. Create your own username and a long password. This installer does not use the `kali` / `kali` login. That pair belongs to Kali's prebuilt images, which you are not using.
7. If it asks for a desktop, choose Xfce. It is the lighter one and the better fit on an Air.

### 6. Switch to a normal desktop

After the installer finishes, shut the VM down.

1. Clear the ISO from the CD/DVD drive.
2. Remove the Serial device.
3. Set the display card to `virtio-gpu-pci`.
4. If a shared-directory setting still points at the installer ISO, clear that too.
5. Start the VM and log in with the user you created.

### 7. Update, then snapshot

Inside Kali, open a terminal:

```bash
sudo apt update && sudo apt full-upgrade -y
```

Reboot. In UTM, take a snapshot named `clean-install`. If a later tool install goes wrong, roll back to this snapshot.

### 8. Burp Suite and browser

**Burp Suite Community** is the local proxy that ships with Kali. A **proxy** here is a program on your own machine that sits between the browser and the website so you can read each request. Burp's proxy listens on `127.0.0.1:8080`, which means "this virtual machine only, port 8080."

**On the Windows VirtualBox lab:** prefer **Proxy** → **Open browser** (see Part 1A). It already sends traffic through Burp.

**On Mac or if you use Firefox:** install the FoxyProxy add-on. Add a profile for `127.0.0.1`, port `8080`. Turn that profile on only while you are testing. With the proxy on, browse to `http://burp`. Download the CA certificate. A **CA certificate** here is the local signing key Burp uses so Firefox will let Burp read HTTPS. Import it in Firefox under Settings, Certificates, Authorities.

**All setups:**

1. Start Burp Suite Community from the Kali menu and accept the project defaults.
2. In Burp, open Target, then Scope. Add only the host names printed as in scope on the program page. Filter the HTTP history so you see in-scope items.
3. Learn these tabs before you hunt: **Proxy** (see and hold a request), **Repeater** (edit one request and send it again), **Intruder** (try many values in one parameter; the free edition is slow on purpose), **Decoder**, **Comparer**. Target Scope is the filter from step 2.
4. When a program requires a header or User-Agent, copy the exact line from that program's page into Burp: Proxy, Options, Match and Replace, Add, type Request header, then enable the rule. Intigriti's own steps are in [Understanding testing requirements](https://kb.intigriti.com/en/articles/5412984-understanding-testing-requirements). Turn the rule on only while you are on that program. A missing header is how researchers get suspended, because the company cannot tell research traffic from an attack.

OWASP ZAP is the free open-source proxy if you want a second option. It uses the same idea on port 8080. Learn Burp first so you and Roy are looking at the same screens.

### 9. Tools to install, and then leave idle

Install names only. How and when to run them is in the WSTG, and only against hosts the open program lists, under its rate limit.

| Tool | What it is for | On Kali |
| --- | --- | --- |
| Nmap | Which ports and services answer | Already installed. Use it only if the program allows a scan. |
| subfinder, amass | Passive name collection from public sources | `sudo apt install subfinder amass` |
| httpx | Which names answer over HTTP | Install `golang-go` first, then the ProjectDiscovery package only if the ARM build succeeds. If it fails, skip it and keep working. |
| ffuf | Tries path and parameter names from a word list | `sudo apt install ffuf` |
| dig, nslookup, whois | DNS records and domain ownership | Already installed |
| SecLists | Word lists used by fuzzing tools | `sudo apt install seclists` |
| sqlmap | Automates SQL injection checks | Already installed. Leave it unused unless the program allows it. |
| Metasploit | Exploit framework | Already installed. Rarely allowed on a web bounty. Leave it unused. |

ZAP and Burp's scanner, and template scanners such as nuclei, produce leads. A lead is not a finding. Many programs ban this class of automation or cap it. Read the policy before you enable any of them.

### 10. Browser profile

Use a separate Firefox profile for hunting so bounty cookies stay out of your normal browsing. Add Wappalyzer (it names the software a site is built with) and a cookie editor. Create the second test account only when the program allows signup.

### 11. Intigriti account

Do this on the Windows host in a normal browser (Brave, Firefox, or Edge), not inside the bounty VM. Official steps: [Creating an Intigriti account](https://kb.intigriti.com/en/articles/5378975-creating-an-intigriti-account).

1. Sign up at [intigriti.com](https://www.intigriti.com/). The username cannot be changed later. It will show on reports and in headers. Pick one you are willing to see in public.
2. Read the [researcher terms](https://kb.intigriti.com/en/articles/5466165-researcher-terms-conditions) before you tick the box. You need to be 18, or 16 with a parent or guardian's permission. You also confirm that an employer or another contract does not forbid this work.
3. Open the activation email and log in.
4. Turn on two-factor authentication with an authenticator app.
5. Fill in address and contact details.
6. Add banking details so a payout has somewhere to go.
7. Start the identity check. Payouts wait on it. Do not send an ID photo to chat, to email, or to Roy.
8. Find your `@intigriti.me` alias in account settings. Mail to that address forwards to your real inbox.
9. Read the [community code of conduct](https://kb.intigriti.com/en/articles/5247238-community-code-of-conduct) once. The short version: stay in scope, be gentle with automation, and stop when impact is shown.

Before the first request to a company, open one program whose status is Open and write down:

- The in-scope list and the out-of-scope list.
- The rate limit.
- The required header or User-Agent, copied exactly.
- Whether they want your test IP address in the report.
- Whether the program pays, or is disclosure only.

If a line is unclear, use that program's **Ask scope question** control and wait.

### 12. Evidence folder

One folder per program, on the VM or in a UTM shared folder that is not a client directory:

```bash
mkdir -p ~/bounty/PROGRAM/{recon,findings}
```

Replace `PROGRAM` with a short slug from the program name. Inside it:

- `scope.md`, the lists and limits you copied from the program page, plus the date you copied them.
- `recon/`, tool output for in-scope names only.
- `notes.md`, a dated log of what you tried, including failures.
- `findings/<bug-name>/`, the requests, responses, screenshots, and a short recording for one bug.
- The Burp project file for that program.

### 13. Practice before any company

Send no traffic to a company program until you can finish a lab without looking up the next click.

- [PortSwigger Web Security Academy](https://portswigger.net/web-security), free, in the browser. Start here.
- [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) and [DVWA](https://github.com/digininja/DVWA), local practice apps. Run them with Docker Desktop on the Mac if you have the disk and the RAM. On an 8 GB Air, keep them off the Kali VM.
- HackTheBox and TryHackMe, for later network practice. They are separate from Intigriti rules.
- [Lakera Gandalf](https://gandalf.lakera.ai/) and PortSwigger's [Web LLM attacks](https://portswigger.net/web-security/llm-attacks) labs, when you reach prompt injection.

The Boundry app in this repo has labeled training flaws, including access-control examples on report routes. Those exist so you can learn on your own machine. They are a local lab. They are not permission to test a client, and they do not replace the PortSwigger labs.

## Part 2: Methodology

Work in four phases. Every new host, parameter, or role you uncover goes back into the map. A host is fair game only when the program page lists it.

```text
Footprint --> Enumerate --> Test --> Business logic --> Report
                 ^            |              |
                 +------------+--------------+
```

Each new fact feeds the map. The report happens the day the impact is clear.

### Phase 1: Footprint

Learn what the program lists and what public records say about those names: DNS, certificate logs, the site's own `robots.txt`, `sitemap.xml`, and `/.well-known/security.txt`, plus old URLs from public archives.

During this pass, write down names the scope already includes that look like dev, staging, admin, api, old, or test. A name you discovered is still out of scope until the program lists it. If you are unsure, ask on the program page.

The techniques and their limits are in the WSTG information-gathering chapter. Use that chapter when you are ready to run a tool. Stay inside the names on `scope.md`.

### Phase 2: Enumerate

For the in-scope hosts, learn what answers, which pages and parameters exist, and where user input enters. Sources are the browser, Burp's HTTP history, the site's JavaScript (search the bundles for `api`, `token`, `admin`, `/v1/`), and public API description files when the app serves them (`/swagger.json`, `/openapi.json`, `/api-docs`, `/graphql`).

Note error pages, cookie names, and how profile or object IDs are shaped. Check the program's rate limit before any scan or path discovery. Many programs cap requests per second or ban broad scanning.

### Phase 3: Test

Automation, if the policy allows it, runs briefly and only to produce leads. A scanner result without a working proof is something programs often reject.

The paid bugs come from manual work. Walk the app as a normal user with Burp on. Replay one interesting request in Repeater and change one thing at a time. Work a single class from Part 3 for the whole session, using the PortSwigger labs as the pattern you already know.

### Phase 4: Business logic

Scanners miss flaws in the order of steps, the price, the coupon, or the role. Competition is lower because of that. Practice this class of thinking in the PortSwigger access-control and business-logic labs first.

On a live program, stay inside the rules, use your own test accounts, and stop when you can show the impact. Watch for a useful difference in error text (the site tells you whether an account exists). A stack trace that reveals framework and file paths is a note for the report, not a reason to keep going.

## Part 3: Bug classes

Study each class from three angles: what the flaw is, the lesson that teaches the test, and disclosed reports that show real impact. Do the labs before you look for the class on Intigriti.

Roy's draft also maps WSTG test IDs (ATHZ-04, INPV-01, INPV-02, CLNT-01, the ATHN and SESS chapters, INPV-05). Open the current [WSTG](https://owasp.org/www-project-web-security-testing-guide/) and use the test with that title. IDs move between editions.

| Class | What it is | OWASP Top 10:2025 | Learn it here | Report to read |
| --- | --- | --- | --- | --- |
| IDOR | The server returns or changes a record by its ID and does not check that the requester owns it. IDOR means insecure direct object reference. | [A01 Broken Access Control](https://owasp.org/Top10/2025/) | [PortSwigger access control](https://portswigger.net/web-security/access-control) | [PayPal secondary-user IDOR](https://hackerone.com/reports/415081). Roy cites $10,500. |
| XSS | Text the site did not encode is later run as script in a browser. XSS means cross-site scripting. Reflected XSS runs for the person who sent it. Stored XSS is saved and shown to other people. | [A05 Injection](https://owasp.org/Top10/2025/) | [PortSwigger XSS](https://portswigger.net/web-security/cross-site-scripting) and the [OWASP XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html) | [Stored XSS on a PayPal sign-in flow](https://hackerone.com/reports/488147). Roy cites $18,900. |
| Broken authentication | Login, session, password reset, or multi-factor logic lets someone act as another user. | [A07 Authentication Failures](https://owasp.org/Top10/2025/) | [PortSwigger authentication](https://portswigger.net/web-security/authentication) | [GitLab password-reset account takeover](https://hackerone.com/reports/2293343). Roy cites $35,000. |
| SQL injection | Input is built into a database query so the input can change the query's meaning. | [A05 Injection](https://owasp.org/Top10/2025/) | [PortSwigger SQL injection](https://portswigger.net/web-security/sql-injection) and the [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html) | [Starbucks SQL injection report](https://hackerone.com/reports/531051). Payout as printed on that report. |

**How to study one class**

1. Read the OWASP Top 10 entry and the matching prevention cheat sheet so you know what correct code looks like.
2. Work the PortSwigger labs for that class in order, apprentice then practitioner.
3. Read 10 to 20 reports from that class's file in the reddelexc lists. Note the feature and the impact, not a payload to paste.
4. Look for it on one in-scope program, following that program's rules.

**What raises severity:** impact on other users' data, no extra click required, account takeover, access to admin functions.

**What programs often close without pay:** impact only on your own account, a missing header by itself, an issue that needs a device the attacker already controls, scanner output with no working proof.

## Part 4: LLM weaknesses and prompt injection

An **LLM** (large language model) is the kind of model behind a chat box that writes answers from prompts. **Prompt injection** is the top risk in the [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/) (LLM01:2025). Text the model reads is treated as instructions, and those instructions can override what the developer intended. It matters most when the model can call tools, read private data, or send output somewhere.

Two shapes, as names:

- **Direct injection.** The user's own message tries to change the model's behavior.
- **Indirect injection.** Instructions hide in content the model reads for someone else, such as a page, an email, a document, or a file it summarizes.

Roy cites HackerOne's 2025 Hacker-Powered Security Report for the growth figures (valid AI reports up 210 percent year over year, prompt injection findings up 540 percent). Treat those percentages as his citation of [that report](https://www.hackerone.com/report/hacker-powered-security). He also notes that some AI programs, including Google's, leave out jailbreaks and direct prompt injection that have no security impact ([The Register, 7 October 2025](https://www.theregister.com/2025/10/07/google_ai_bug_bounty/)).

Most AI programs pay for a security consequence: another user's data exposed, a tool action the user did not ask for, or model output that the web app then renders as HTML (that last one is cross-site scripting with a new kind of input). A chatbot that says something odd, with no security impact, is often out of scope. Read the program's AI policy before you test.

**OWASP LLM Top 10:2025, names only.** Descriptions and fixes are on the project page.

| ID | Risk |
| --- | --- |
| LLM01 | Prompt Injection |
| LLM02 | Sensitive Information Disclosure |
| LLM03 | Supply Chain |
| LLM04 | Data and Model Poisoning |
| LLM05 | Improper Output Handling |
| LLM06 | Excessive Agency |
| LLM07 | System Prompt Leakage |
| LLM08 | Vector and Embedding Weaknesses |
| LLM09 | Misinformation |
| LLM10 | Unbounded Consumption |

Practice on the PortSwigger Web LLM labs and on Gandalf. Both are built to be attacked. A customer chatbot on Intigriti is in play only when the program lists it and the AI rules allow the test.

## Part 5: Writing the report

A report gets paid when a triager can reproduce it in about five minutes and see real impact. Write it the day you confirm the bug, from the notes you kept as you went.

**While testing, keep**

- Dated notes of every request you tried, including failures.
- The raw request and response from Burp (right-click, Copy to file) for each step that matters.
- Screenshots or a short recording of the before and after.
- Which account is the attacker and which is the victim, with their IDs.

**Proof rules**

- Use only your own test accounts, and the smallest proof that shows the impact.
- Do not pivot further, keep access, or take a data dump after the impact is clear.
- If you hit real user data by accident, stop, do not keep it, and say so in the report.

**Template**

```markdown
## Title
[Bug class] in [feature or endpoint] allows [attacker] to [impact]

## Summary
Two or three sentences: what is broken, where, and why it matters.

## Severity
Your severity rating, using the program's own table when it has one.
If you also compute CVSS, include the vector and one line of reasoning.

## Steps to reproduce
1. Log in as Attacker (user id ...).
2. Send this request: (raw request)
3. Observe: (raw response or screenshot)

## Impact
Who is affected, what an attacker gains, and whether the other person has to click anything.

## Proof of concept
Screenshots, a video link, a minimal script if the steps need one.

## Suggested fix
One or two lines. Example: check object ownership on the server.

## Notes
Scope confirmation, test accounts used, any data touched.
```

**CVSS** is a published formula that turns impact and ease into a score. Programs often have their own table. Use theirs when it exists.

| Rating | Typical examples |
| --- | --- |
| Critical | Account takeover with no extra click, remote code execution, mass data exposure |
| High | Stored XSS on a main domain, IDOR that reads another user's private data, an authentication bypass |
| Medium | Reflected XSS that needs a click, IDOR on low-sensitivity data, cross-site request forgery on an important action |
| Low | Information disclosure with little impact, a missing rate limit on a minor action |

**Cross-site request forgery** means the browser sends a logged-in user's request to a site because another page told it to, and the site accepts it.

Triage will close some reports as duplicate (someone filed it first), informative (real, and they will not pay), or not applicable (outside the rules). Read the reason and adjust. Be polite. The first paid report is the slow one.

## Notable cases

Roy's point, kept: the large payouts in his list come from simple logic flaws in login, password reset, and money movement. Amounts below are his citations. Confirm on the link before you quote one.

| Year | Case | Researcher | Payout he cites | Lesson |
| --- | --- | --- | --- | --- |
| 2025 | [Gemini "Trifecta"](https://www.tenable.com/security/research/tra-2025-23) | Tenable Research | Awarded, amount undisclosed | Indirect prompt injection pays when data leaves the user's account |
| 2024 | [GitLab password reset to an unverified email](https://hackerone.com/reports/2293343) | asterion04 | $35,000 | Account takeover in a reset flow. Roy also points at [CVE-2023-7028](https://nvd.nist.gov/vuln/detail/CVE-2023-7028) |
| 2023 | [Google Bard indirect prompt injection](https://www.simonwillison.net/2023/Nov/4/hacking-google-bard-from-prompt-injection-to-data-exfiltration) | Johann Rehberger | Reported and fixed | Once a model reads mail and documents, attacker-supplied content is a path |
| 2022 | [Android exploit chain, reported as Google's largest single reward](https://www.itpro.com/security/370116/google-pays-largest-ever-bug-bounty-worth-ps500000) | Undisclosed | $605,000 | Full chains on hardened targets sit at the top tier |
| 2022 | [Wormhole bridge](https://portswigger.net/daily-swig/blockchain-bridge-wormhole-pays-record-10m-bug-bounty-reward) | satya0x | $10,000,000 | Web3 bounties scale with funds at risk |
| 2021 | Polygon Plasma bridge, same PortSwigger article | Gerhard Wagner | $2,000,000 | The record Wormhole later passed |
| 2020 | [Sign in with Apple](https://www.darkreading.com/vulnerabilities---threats/apple-pays-researcher-$100000-for-critical-vulnerability/d/d-id/1337969) | Bhavuk Jain | $100,000 | One bad check in single sign-on hit every app that used it |
| 2019 | [HackerOne session cookie](https://hackerone.com/reports/745324) | Disclosed on HackerOne | $20,000 | Session handling stays high value |
| 2019 | [PayPal stored XSS](https://hackerone.com/reports/488147) and a [bypass of the fix](https://hackerone.com/reports/510152) | Disclosed on HackerOne | $18,900 and $20,000 | Retest the fix. Roy says the bypass paid more than the original |
| 2018 | [PayPal IDOR, secondary users](https://hackerone.com/reports/415081) | Disclosed on HackerOne | $10,500 | A swapped ID in a business API |
| 1981 | First known bounty, Hunter & Ready |  | A Volkswagen Beetle | The idea is old. Roy cites [Wikipedia](https://en.wikipedia.org/wiki/Bug_bounty_program) |

Roy also cites HackerOne's 2025 report for scale: $81 million paid to researchers in that report year, across 1,950 enterprise programs. Confirm on the [HackerOne report](https://www.hackerone.com/report/hacker-powered-security) before you quote it.

## Resources

| Resource | Use it for |
| --- | --- |
| [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/) | What correct prevention looks like for each class |
| [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/) | The testing checklist, one chapter per area |
| [OWASP Top 10:2025](https://owasp.org/Top10/2025/) | Current web risk categories |
| [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/) | AI and LLM risk categories |
| [MDN: HTTP and web security](https://developer.mozilla.org/en-US/docs/Web/Security) | HTTP, cookies, and the same-origin policy |
| [PortSwigger Web Security Academy](https://portswigger.net/web-security) | Free labs for every class in this guide, including Web LLM attacks |
| [HackerOne Hacktivity](https://hackerone.com/hacktivity) | Disclosed reports as they are published |
| [reddelexc/hackerone-reports, tops by bug type](https://github.com/reddelexc/hackerone-reports/tree/master/docs/tops_by_bug_type) | Ranked disclosed reports per class. Roy says the lists were updated November 2026 |
| [OSINT Framework](https://osintframework.com/) | A map of public-source tools. OSINT means open-source intelligence, facts gathered from public records |
| [Exploit-DB Google Hacking Database](https://www.exploit-db.com/google-hacking-database) | A catalog of search operators. Use one only against a host the program lists |
| [disclose.io](https://disclose.io/) | Safe-harbor language and a program directory |
| [Intigriti researcher help](https://kb.intigriti.com/en/collections/2956890-researchers) | Account, alias, headers, and testing requirements |
| [CyberFlow, Best Way to Learn](https://youtu.be/1ve-YrLOE7E) | Learning stack and mindset |
| [CyberFlow, How To Learn Bug Bounty Hunting (2026)](https://www.youtube.com/watch?v=1F0mEkfxlaM) | IDOR, XSS, auth overview |
| [bug-bounty-crash-course.md](bug-bounty-crash-course.md) | 90-day plan and assistant rules |

**Platforms, later.** You are starting on Intigriti. Other public platforms Roy listed, for when you are ready to add one: HackerOne, Bugcrowd, YesWeHack, Immunefi (Web3), Google Bug Hunters, Apple Security Bounty, Microsoft MSRC. Each has its own scope rules and its own alias or header. Read those before you reuse anything from this Intigriti setup.

**Practice targets:** PortSwigger labs, OWASP Juice Shop, DVWA, HackTheBox, TryHackMe, Lakera Gandalf.

## First week, in order

**If the Windows VirtualBox lab is already running**, use the [crash course Week 1 kickoff](bug-bounty-crash-course.md#week-1-kickoff-do-this-next) checklist instead.

**New MacBook Air lab only:**

1. Read About This Mac. Confirm chip, memory, and about 70 GB free.
2. Install UTM. Download the matching Kali 2026.3 installer. Check the SHA-256.
3. Create the VM (Virtualize, NAT, RAM from the table, 64 GB disk). Add the Serial device. Install. Remove Serial, clear the ISO, set `virtio-gpu-pci`.
4. Update Kali. Take the `clean-install` snapshot.
5. Burp **Open browser** or Firefox with FoxyProxy and CA certificate.
6. Intigriti on the host browser: 2FA and identity check.
7. First PortSwigger **Access control** Apprentice lab.
8. Do not hunt a live program until Phase A exit tests in the crash course are done.

Roy uses his own machine and Intigriti account. Compare lab notes. Do not share logins.
