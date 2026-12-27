package com.flawtrail.burp.proof;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A raw HTTP message as proof: without the cookies, and without the headers that every browser
 * and proxy adds and no reader needs. The same rules as in Flawtrail itself
 * (packages/core/src/http-message.ts there), and here the keys in headers go too.
 */
public final class StripHttp {
    /** `removed`: the names of what was left out, each once. */
    public record Stripped(String text, List<String> removed) {}

    /** Sent by every browser, or only about the connection. Origin, Host and Content-Type say something, so they stay. */
    private static final Pattern REQUEST_NOISE = names(
        "cookie", "user-agent", "referer", "accept(?:-(?:language|encoding|charset))?", "sec-[\\w-]+", "upgrade-insecure-requests", "priority", "dnt", "save-data",
        "cache-control", "pragma", "if-none-match", "if-modified-since", "connection", "keep-alive", "proxy-connection", "te", "content-length",
        "x-client-data", "traceparent", "tracestate", "baggage", "sentry-trace", "newrelic", "x-(?:request|correlation|trace)-id", "x-(?:b3|datadog)-[\\w-]+");
    /** What servers and the networks before them add. Cache-Control, X-Cache, Server and the security headers can be the finding, so they stay. */
    private static final Pattern RESPONSE_NOISE = names(
        "date", "etag", "last-modified", "vary", "via", "expires", "pragma", "connection", "keep-alive", "accept-ranges", "accept-ch", "content-length", "transfer-encoding",
        "alt-svc", "nel", "report-to", "reporting-endpoints", "server-timing", "priority", "traceparent", "x-(?:request|correlation|trace)-id", "x-runtime",
        "x-served-by", "x-timer", "cf-ray", "x-amz-(?:id-2|request-id|cf-id|cf-pop)", "x-amzn-[\\w-]+", "x-azure-ref", "x-envoy-[\\w-]+", "x-vercel-id", "x-nf-request-id", "fly-request-id");
    /** These decide where a message ends, which is the finding itself in request smuggling. */
    private static final Pattern FRAMING = names("content-length", "connection", "te");
    /** Headers that let somebody in. Their name says enough. */
    private static final Pattern OPENS = Pattern.compile("(?i)(?:.*-)?(?:authorization|auth|token|secret|password|jwt|credentials?|session(?:-?id)?|(?:api|access)-?key|signature)");
    /** Somebody put this there: a header that carries the attack is the proof. */
    private static final Pattern ATTACK = Pattern.compile("(?i)[<>`']|\\$\\{|\\{\\{|\\.\\.[/\\\\]|\\(\\)\\s*\\{|%(?:0[ad]|00|27|3c)|\\bunion\\b.+\\bselect\\b|\\bsleep\\s*\\(");

    private static final Pattern GAP = Pattern.compile("\\n[ \\t]*\\n");
    private static final Pattern RESPONSE = Pattern.compile("^\\s*HTTP/\\d");
    private static final Pattern HEADER = Pattern.compile("^([\\w-]+)[ \\t]*:(.*)$");
    private static final Pattern GOES_ON = Pattern.compile("^[ \\t]+\\S");
    private static final Pattern COOKIE_VALUE = Pattern.compile("=([^;]*)");
    private static final Pattern SCHEME = Pattern.compile("(?i)^\\s*(?:(?:bearer|basic|digest|negotiate|ntlm|token|apikey|aws4-hmac-sha256)\\s+)?");

    private StripHttp() {}

    private static Pattern names(String... names) {
        return Pattern.compile("(?i)(?:" + String.join("|", names) + ")");
    }

    /** The body stays as it is. A cookie that is set keeps its name and flags, because those can be the finding. */
    public static Stripped strip(String raw) {
        String text = raw.replace("\r\n", "\n").replace('\r', '\n');
        Matcher gap = GAP.matcher(text);
        int end = gap.find() ? gap.start() : text.length();
        String[] lines = text.substring(0, end).split("\n", -1);
        boolean response = RESPONSE.matcher(lines[0]).find();
        Pattern noise = response ? RESPONSE_NOISE : REQUEST_NOISE;
        boolean smuggling = !response && List.of(lines).stream().skip(1).anyMatch(l -> l.matches("(?i)transfer-encoding\\s*:.*"));
        Map<String, String> removed = new LinkedHashMap<>();
        List<String> kept = new ArrayList<>(List.of(lines[0]));
        boolean dropping = false;
        for (String line : List.of(lines).subList(1, lines.length)) {
            // A value can go on in the next line.
            if (GOES_ON.matcher(line).find()) {
                if (!dropping) kept.add(line);
                continue;
            }
            Matcher header = HEADER.matcher(line);
            boolean is = header.matches();
            String name = is ? header.group(1) : "";
            String value = is ? header.group(2) : "";
            boolean attack = ATTACK.matcher(value).find();
            dropping = is && !attack && noise.matcher(name).matches() && !(smuggling && FRAMING.matcher(name).matches());
            if (dropping) {
                removed.putIfAbsent(name.toLowerCase(Locale.ROOT), name);
                continue;
            }
            String shorter = line;
            if (is && !attack && response && name.equalsIgnoreCase("set-cookie")) shorter = withoutCookie(line);
            else if (is && !attack && OPENS.matcher(name).matches()) {
                shorter = withoutKey(line, name, value);
                // What goes on in the next line is the rest of it.
                dropping = !shorter.equals(line);
            }
            if (!shorter.equals(line)) removed.putIfAbsent(name.toLowerCase(Locale.ROOT), "the value of " + name);
            kept.add(shorter);
        }
        if (removed.isEmpty()) return new Stripped(raw, List.of());
        return new Stripped(String.join("\n", kept) + text.substring(end), List.copyOf(removed.values()));
    }

    private static boolean empty(String value) {
        return value.isBlank() || value.strip().equals("…");
    }

    private static String withoutCookie(String line) {
        Matcher m = COOKIE_VALUE.matcher(line);
        return !m.find() || empty(m.group(1)) ? line : line.substring(0, m.start()) + "=…" + line.substring(m.end());
    }

    /** "Authorization: Bearer …": the kind of key says something, the key doesn't. */
    private static String withoutKey(String line, String name, String value) {
        Matcher scheme = SCHEME.matcher(value);
        String before = scheme.find() ? scheme.group() : "";
        if (empty(value.substring(before.length()))) return line;
        return name + ":" + (before.isBlank() ? " " : before) + "…";
    }
}
