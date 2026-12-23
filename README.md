# Dialer Health Check

A free, read-only health check for **VICIdial / ViciBox** servers. One file, no installation, about 10 seconds.
It lists what is wrong in plain words, why it matters and what to do about it.

## Run it

Put `dialer_check.py` on the dialer and run it as root:

```
python3 dialer_check.py
```

To post the result in a forum, hide IP addresses, carrier names and campaign names:

```
python3 dialer_check.py --share
```

`--json` prints the result for scripts. Exit code: 0 = fine, 1 = warnings, 2 = problems, 3 = could not run.

## What it checks

- VICIdial background programs that stopped (`ASTupdate`, `ASTVDauto` and the others)
- VICIdial lines missing from root's crontab
- Clocks that disagree: the cause of "time synchronization problem" on agent screens
- Phone and carrier changes that never reach Asterisk
- Carriers that do not answer, and carrier logins that fail
- Webphones: secure port off, certificate expired or about to expire ("No one is in your session")
- Campaigns with agents waiting and no leads in the hopper
- Dropped calls above 3%
- Campaigns that ignore the do-not-call list or call outside 8 am to 9 pm
- Database: not answering, out of connections, damaged tables, oversized log tables
- Default VICIdial passwords
- Disk, memory, load and services

## Is it safe?

- **It changes nothing.** It reads files, runs status commands and sends the database only `SELECT` and `SHOW`. Anything else is refused in the code.
- **It sends nothing.** No telemetry, no account, no internet needed.
- It is one readable Python file. Read it before you run it.

If a phone or carrier change is waiting, it watches for up to 2 minutes to see whether it goes through.

Needs Python 3. It covers `chan_sip` carriers (`sip show peers`); PJSIP carriers are not checked yet.

## Want it watched all day?

[OpsAgent](https://www.globalconnectionsolution.com/opsagent/) runs these checks and more around the clock on VICIdial, ASTPP and FreePBX, and prepares the fix for you to approve.

Made by Global Connection Solutions. MIT licence. Not affiliated with the VICIdial Group; VICIdial is their trademark.
