# Security

Please report a vulnerability in private, and not in an issue. Open the [Security tab of flawtrail/flawtrail](https://github.com/flawtrail/flawtrail/security) and press "Report a vulnerability". Say that it is about the extension for Burp Suite. The policy there counts here too.

Never put real findings, keys or data of a customer in a report. Invented ones show the same.

Only the newest release gets fixes.

## What counts

- A key that ends up in a log, an error, a project file or on a command line, or goes to another address than the one that was given.
- A page or a response that makes the extension send, open or run something.
- Something sent that the dialog, the tab or the README doesn't say.

That Burp's Logger and other extensions can see the calls is known, and in the README.
