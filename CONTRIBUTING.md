# Contributing

Thank you for helping. For a larger change, open an issue first, so that nobody works for nothing.

```sh
./gradlew check       # style, tests, and the API of the oldest Burp that is supported
./gradlew pictures    # draws the screens to build/pictures
```

The tests run without Burp and without a network. They use a Flawtrail and a Burp that aren't real (`src/test/java/com/flawtrail/burp/fake`).

Where things are, in `src/main/java/com/flawtrail/burp`:

- `signin`: signing in, the keys and where they are kept
- `api`: the calls to Flawtrail
- `proof`: requests and responses as text, what is left out and what is cut
- `findings`: severities, scanner issues and the scope
- `log`: the activity log
- `core`: the state of it all, and what is on its way
- `ui`: the screens
- `suite`: the only place that knows Burp

A few rules:

- No new library, unless it saves much work and is well kept.
- Nothing that takes time runs on the thread of the window or of Burp's requests.
- What comes from a server or a target is never shown as HTML.
- `StripHttp`, `Secrets` and `Fingerprint` do the same as Flawtrail's own code. Change them there first.
- Words are plain, short English. An error says what to do.
- Examples use invented names and `.example` addresses.

By contributing you agree that your work is under the [MIT licence](LICENSE).
