# shrike-dashboard

A local web page to watch scans and read results, for people who prefer a browser to a terminal.

```
shrike dashboard              # opens your browser
shrike dashboard --no-open    # only prints the link
shrike dashboard --port 8900  # a fixed port instead of a free one
```

Press Ctrl+C to stop it.

## What it shows

- **Scans**: every scan with its status, open findings by severity, and how many checks gave no result.
- **One scan**: progress by phase with the reason for every step that did not run, findings with filters, evidence and
  advice, test results, requirements and standards, and what was not checked. The list, overview and progress pages of a
  running scan update by themselves.
- **Reports**: the HTML report opens in the browser, the other formats download. A report that is missing is not written;
  the page shows the command for it.

It only reads. It never starts, approves, cancels or deletes anything. Where you need to act, it shows the `shrike` command
to run in a terminal.

## How your findings stay private

- It listens on 127.0.0.1 only, so other computers cannot reach it.
- Each start makes a new random link that works once. Opening it stores a cookie that scripts cannot read. Without the cookie
  every page is refused. For another browser, start the dashboard again.
- Browsers send cookies to every port of a host. Another web server on this computer that you open in the same browser could
  therefore read the cookie and use it while the dashboard runs. Stop the dashboard when you do not need it.
- It checks the `Host` header and where each request comes from, so other web pages cannot read it through your browser. It
  accepts only GET.
- Scan data is untrusted. Everything is escaped, and a strict content security policy blocks any script but its own.
- It shows the same redacted data as the reports, and only evidence files that a report names. HTML and SVG evidence is shown
  as plain text. Raw tool logs are never served. As in the reports, text inside screenshots is not redacted.

## Limits

- Pages work without JavaScript. Then a running scan reloads every 10 seconds, and there are no copy buttons.
- The findings and tests pages of a running scan do not update by themselves, so that they do not move while you read.
- A long approval request is shown in full, but it can only be answered in a terminal.
