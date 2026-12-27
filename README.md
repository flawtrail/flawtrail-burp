<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/banner-dark.png">
  <img src=".github/banner-light.png" alt="Flawtrail for Burp Suite, where a request becomes a finding">
</picture>

# Flawtrail for Burp Suite

Send what you find in Burp Suite to [Flawtrail](https://github.com/flawtrail/flawtrail), the open source platform for pentest reports: a request and its response as a new finding, as proof for one that is there, or what Burp's scanner reported.

**This is new.** It has tests of its own, but nobody has used it in a real pentest yet. If something goes wrong, please [tell us](https://github.com/flawtrail/flawtrail-burp/issues).

It works in the Community Edition and in Professional, from version 2024.12. Scanner issues need Professional. Your Flawtrail has to be newer than 0.1.0-beta.11.

![The dialog "Send to Flawtrail" with a title, a CVSS vector and the request, where the key in the Authorization header is left out](docs/send.png)

The rest is in a tab of its own: the connection, the engagement you work in, the activity log and what was sent.

![The tab Flawtrail in Burp](docs/tab.png)

`./gradlew pictures` draws these again, with invented data.

## Install it

1. [Build it](#build-it), which takes one command. The first release, with a file to download, comes when it has been tried out.
2. In Burp, open Extensions, press Add, choose the type Java and the file `build/libs/flawtrail-burp-0.1.0.jar`.
3. Open the tab Flawtrail, write the address you open Flawtrail at, and press Connect.
4. Your browser shows a page of your Flawtrail. Sign in, choose which engagements Burp may reach, and press Allow. Tick "Write in my name" there if your findings should be your own drafts. Without it they wait in triage until a person accepts them.
5. Choose the engagement you work in. Burp remembers it for this project.

## Use it

**Requests.** Right-click one or more requests anywhere in Burp and choose Extensions, Flawtrail, Send to Flawtrail. Give the finding a title and a severity, or a CVSS 3.1 vector. Or choose "Proof for a finding that is there" and look for it by its title or number. Everything the dialog shows can be changed before it is sent. Enter sends, or Ctrl+Enter while you write in a field of several lines. Escape closes.

**Scanner issues.** Right-click them in Burp the same way. The same issue on several pages of one host becomes one finding with all its addresses. What is there already is left out, and new addresses are added to it. That also works for issues that somebody imported from a Burp report.

**Activity log.** Off until you turn it on in the tab, for one engagement at a time. It then stays on for this Burp project until you turn it off. It sums up what Burp's tools send to targets in scope, and shows you each line before it goes out, every ten minutes.

**Scope.** When the engagement says what is in scope, the dialog warns you before you send something that isn't. Burp never looks up a name for that.

When Flawtrail doesn't answer, what you sent waits in the tab and goes out automatically later. It is kept in memory only, so it is lost when you close Burp first.

## What is sent

Nothing goes anywhere but to the address you gave. There is no telemetry and no check for updates.

- **A finding**: what is in the dialog when you press Send.
- **Requests and responses**: as the dialog shows them. Cookies, keys in headers, and headers that browsers and networks add are left out first, and you can put them back. The dialog says when something in a body or an address looks like a password or a token. That it says nothing is no promise. About 16,000 characters of a long body are sent, or up to 65,536 when you ask for more. What isn't text is left out.
- **The activity log**: the tool, the host, the first and the last time, how many requests, and up to five methods and paths. Never bodies, headers or what follows a question mark. Parts of a path that look like a token are left out.

## Where your key is

Burp never sees your password. It gets a key for an hour and one to renew it with. They are kept

- on Windows: encrypted for your account (DPAPI), in a file under `%LOCALAPPDATA%\Flawtrail`;
- on macOS: in your login keychain, as "Flawtrail for Burp";
- on Linux: in the password store of your desktop, through `secret-tool`. Install `libsecret-tools` (Debian, Ubuntu) or `libsecret` (Fedora, Arch) for it.

Where that doesn't work, the key is kept until Burp closes, and the tab says so. Disconnect ends the connection in Flawtrail too. You can also end it there, under Your account and Connected apps.

The calls go through Burp's own HTTP, so your upstream proxy and your certificate authorities count. They aren't in the proxy history, the site map or the project file. **Burp's Logger does show them, with the key**, until you close Burp. That is so for every extension that uses Burp's HTTP, and other extensions you loaded can see them too. Load only extensions you trust, and look out when you export from Logger.

An address needs `https://`, except on your own computer. If the certificate is from your own authority, add that one in Burp's settings, under Network, TLS. Checking certificates can't be turned off.

## Build it

You need Java 21 or newer, and nothing else:

```sh
./gradlew build
```

The .jar is in `build/libs`. On Windows, write `gradlew build`. The same sources and the same Java version give the same file.

## Licence

[MIT](LICENSE). Burp Suite is a trademark of PortSwigger Ltd, which has nothing to do with this extension.
