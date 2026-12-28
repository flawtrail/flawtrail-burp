package com.flawtrail.burp.proof;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Passwords, tokens and keys in a text. The patterns are those of Flawtrail itself
 * (packages/core/src/secrets.ts there), so that every tool hides the same. That nothing was
 * found is no promise.
 */
public final class Secrets {
    /** The text with "…" where each one was, and what they were: "a password", "a cookie". */
    public record Found(String text, List<String> what) {}

    /** Group 1 stays, group 2 is the secret. `when`: only for a text in which this means something. */
    private record Kind(String what, Pattern pattern, Pattern when) {
        Kind(String what, String pattern) {
            this(what, Pattern.compile(pattern), null);
        }
    }

    /** Taken out already, or where one goes: …, ***, $TOKEN, {token}, FUZZ, REDACTED. */
    private static final Pattern NOTHING = Pattern.compile("(?i)(?:…|\\.{3}|\\*+|x{3,}|\\$.*|%\\w+%|\\{.*|<.*|\\^\\w+\\^|FUZZ\\w*|\\[?(?:redacted|removed)\\]?|true|false|null|none|undefined|required|optional|yes|no|on|off)");
    /** Tools where -p takes a password. For most others it is a port. */
    private static final Pattern LOGS_IN = Pattern.compile("(?i)(?:^|[\\s/\\\\|;&(])(?:nxc|netexec|crackmapexec|cme|evil-winrm|smbmap|sshpass|mysql|mysqldump|mongo|mongosh|certipy(?:-ad)?|bloodhound(?:-python|\\.py)?|bloodyad|kerbrute|wfuzz|medusa|ncrack|hydra|xfreerdp|wmiexec|psql)(?:\\.py|\\.exe)?(?=\\s)");
    private static final String NAMES = "(?:pg|ssh)?pass(?:word|wd|phrase)?|pwd|secret|client[_-]?secret|api[_-]?key|access[_-]?key(?:[_-]?id)?|secret[_-]?(?:access[_-]?)?key|private[_-]?key|(?:access|refresh|id|auth|bearer|session|csrf|api)[_-]?token|token|session(?:[_-]?id)?|jsessionid|phpsessid|passord";
    private static final String VALUE = "[^\\s\"'&;,<>\\\\]{3,400}";

    /** What stands before a password on a command line. */
    private static final String FLAG = "(?i)((?:^|\\s)--?(?:[\\w-]{1,30}-)?(?:pass(?:word|wd|phrase)?|pwd|secret|token|hashes)(?:=|\\s{1,5})";
    private static final String NAMED = "(?i)((?:^|[^\\w-]|_)(?:" + NAMES + ")=";
    private static final List<Kind> KINDS = List.of(
        new Kind("a private key", "(-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----)([\\s\\S]{1,8000}?)(?=-----END|\\z)"),
        new Kind("an Authorization header", "(?i)(\\b(?:proxy-)?authorization\\s{0,5}[:=]\\s{0,5}[\"']?(?:(?:bearer|basic|digest|negotiate|ntlm|token|apikey)\\s{1,5})?)([^\\s\"'\\r\\n][^\"'\\r\\n]{2,4000})"),
        // The name and flags of a cookie that is set can be the finding.
        new Kind("a cookie", "(?i)(\\bset-cookie\\s{0,5}:\\s{0,5}[^=\\s;\"']{1,100}=)([^;\"'\\r\\n]{3,4000})"),
        new Kind("a cookie", "(?i)((?<!set-)\\bcookie\\s{0,5}:\\s{0,5}[^=\\s;\"']{1,100}=)([^\"'\\r\\n]{3,4000})"),
        new Kind("a cookie", "((?:^|\\s)(?:-b|--cookie)(?:=|\\s{1,5})[\"'][^=\\s;\"']{1,100}=)([^\"'\\r\\n]{3,4000})"),
        new Kind("a cookie", "((?:^|\\s)(?:-b|--cookie)(?:=|\\s{1,5})[^=\\s;\"']{1,100}=)([^\"'\\s]{3,4000})"),
        new Kind("a key", "(?i)(\\b(?:x-)?(?:api-key|auth-token|access-token|csrf-token|xsrf-token|amz-security-token)\\s{0,5}:\\s{0,5})([^\\s\"'\\r\\n]{3,1000})"),
        new Kind("a password", "(?i)(\\b[a-z][a-z0-9+.-]{1,20}://[^\\s/:@\"']{1,100}:)([^\\s/@\"']{1,200})(?=@)"),
        new Kind("a token", "(\\b)(eyJ[\\w-]{5,2000}\\.[\\w-]{5,4000}(?:\\.[\\w-]{0,2000})?)"),
        new Kind("a key", "(\\b)((?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_\\w{20,255}|github_pat_\\w{20,255}|glpat-[\\w-]{20,100}|xox[abeoprs]-[\\w-]{10,250}|AIza[\\w-]{35}|sk[-_](?:live_|test_)?[\\w-]{20,200}|(?:mca|mcr|mcc)_[\\w-]{20,100}|npm_\\w{30,60})"),
        new Kind("a password hash", "(?i)(\\b)([0-9a-f]{32}:[0-9a-f]{32})(?![0-9a-f])"),
        new Kind("a password hash", "(\\$(?:krb5(?:tgs|asrep|pa)|2[aby]|6|5|1|y|argon2\\w{0,2}|NT)\\$)([\\w$*./@+=:,-]{8,8000})"),
        new Kind("a password hash", "(?i)((?:^|\\s)-H\\s{0,5}[\"']?)(:?[0-9a-f]{32})(?![0-9a-f])"),
        // In quotes one can have spaces: --password "…", password="…". A sentence in JSON is none.
        new Kind("a password", FLAG + "\")([^\"\\r\\n]{3,400})(?=\")"),
        new Kind("a password", NAMED + "\")([^\"\\r\\n]{3,400})(?=\")"),
        new Kind("a password", FLAG + "')([^'\\r\\n]{3,400})(?=')"),
        new Kind("a password", NAMED + "')([^'\\r\\n]{3,400})(?=')"),
        // --password=…, --token …, /p:…
        new Kind("a password", "(?i)((?:^|\\s)--?(?:[\\w-]{1,30}-)?(?:pass(?:word|wd|phrase)?|pwd|secret|token|api-?key|hashes)(?:=|\\s{1,5})[\"']?)(" + VALUE + ")"),
        new Kind("a password", "(?i)((?:^|\\s)/p(?:ass(?:word)?)?:[\"']?)([^\\s\"']{1,200})"),
        // curl -u name:…
        new Kind("a password", "((?:^|\\s)(?:-u|--user|--proxy-user)(?:=|\\s{0,5})[\"']?[^\\s:\"']{1,100}:)(?!//)([^\\s\"']{1,200})"),
        new Kind("a password", Pattern.compile("((?:^|\\s)-p\\s{0,5}[\"']?)([^\\s\"']{3,200})"), LOGS_IN),
        // Impacket: domain/name:…@host
        new Kind("a password", "((?:^|\\s)[\"']?[\\w.-]{1,100}/[\\w.$-]{1,100}:)([^\\s@\"']{1,200})(?=@)"),
        // password=…, "token": "…"
        new Kind("a password", "(?i)((?:^|[^\\w-]|_)(?:" + NAMES + ")(?:\\\\?[\"'])?[ \\t]{0,3}(?:=|:)[ \\t]{0,3}(?:\\\\?[\"'])?)(" + VALUE + ")"));

    private static final Pattern TOKEN_NAMES = Pattern.compile("(?i)token|session|sessid|key|csrf");
    private static final Pattern SCHEME = Pattern.compile("(?i)^(?:bearer|basic|digest|negotiate|ntlm|token|apikey)\\s+");
    private static final Pattern PORTS = Pattern.compile("[\\d,-]+");

    private Secrets() {}

    public static Found takeOut(String raw) {
        Set<String> found = new LinkedHashSet<>();
        String text = raw;
        for (Kind kind : KINDS) {
            if (kind.when != null && !kind.when.matcher(raw).find()) continue;
            text = kind.pattern.matcher(text).replaceAll(m -> {
                String before = m.group(1);
                String bare = SCHEME.matcher(m.group(2).strip()).replaceFirst("");
                if (NOTHING.matcher(bare).matches() || bare.startsWith("…")) return Matcher.quoteReplacement(m.group());
                // Ports after -p, for a tool that takes both.
                if (kind.when != null && PORTS.matcher(bare).matches()) return Matcher.quoteReplacement(m.group());
                boolean named = kind.what.equals("a password") && TOKEN_NAMES.matcher(before).find();
                found.add(!named ? kind.what : before.toLowerCase(Locale.ROOT).contains("key") ? "a key" : "a token");
                return Matcher.quoteReplacement(before + "…" + (kind.what.equals("a private key") ? "\n" : ""));
            });
        }
        return new Found(found.isEmpty() ? raw : text, List.copyOf(found));
    }
}
