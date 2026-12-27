package com.flawtrail.burp.findings;

import com.flawtrail.burp.api.Engagement;
import com.flawtrail.burp.api.Engagement.Target;
import java.math.BigInteger;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Whether an address is in the scope of an engagement. The scope is written by people, for
 * people: what can't be read as an address says nothing. It never looks up a name.
 */
public final class ScopeCheck {
    private static final Set<String> KINDS = Set.of("url", "domain", "host", "ip_range", "api");
    private static final Pattern URL = Pattern.compile("(?i)^([a-z][a-z0-9+.-]*)://([^/?#\\s\\\\]+)([^?#\\s]*).*$");
    private static final Pattern RANGE = Pattern.compile("^(\\d+\\.\\d+\\.\\d+\\.)(\\d+)-(?:\\1)?(\\d+)$");

    /** A line of the scope as something to compare with. `six`: an IPv6 address. `port` 0 is any, -1 the usual two. */
    private record Rule(Target from, String host, boolean six, BigInteger low, BigInteger high, int port, String path, int narrow) {}

    private final String code;
    private final List<Rule> in = new ArrayList<>();
    private final List<Rule> out = new ArrayList<>();

    public ScopeCheck(Engagement e) {
        code = e.code();
        for (Target t : e.in()) read(t).ifPresent(in::add);
        for (Target t : e.out()) read(t).ifPresent(out::add);
    }

    /** Whether there is an address in it at all. Without one it says nothing about anything. */
    public boolean saysSomething() {
        return !in.isEmpty();
    }

    /** What to warn of. Empty: nothing, or nobody knows. */
    public Optional<String> warning(String url) {
        Matcher m = URL.matcher(url);
        if (!m.matches()) return Optional.empty();
        Optional<Rule> no = best(out, url);
        Optional<Rule> yes = best(in, url);
        // "Not *.shop.example, but pay.shop.example": the narrower one counts.
        if (no.isPresent() && (yes.isEmpty() || no.get().narrow >= yes.get().narrow)) {
            Target t = no.get().from;
            String host = hostOf(m.group(2));
            return Optional.of(host + " is out of scope in " + code + (t.value().equalsIgnoreCase(host) ? "" : ": " + t.value()) + "." + (t.notes().isEmpty() ? "" : " " + t.notes()));
        }
        if (yes.isEmpty() && saysSomething()) return Optional.of(m.group(2) + (path(m.group(3)).equals("/") ? "" : path(m.group(3))) + " isn't in the scope of " + code + ".");
        return Optional.empty();
    }

    /** In scope, for the activity log. */
    public boolean covers(String url) {
        return best(in, url).isPresent() && warning(url).isEmpty();
    }

    private static Optional<Rule> best(List<Rule> rules, String url) {
        Matcher m = URL.matcher(url);
        if (!m.matches()) return Optional.empty();
        String host = hostOf(m.group(2));
        int usual = m.group(1).equalsIgnoreCase("https") ? 443 : 80;
        int port = portOf(m.group(2), usual);
        String path = path(m.group(3));
        BigInteger ip = ip(host);
        return rules.stream()
            .filter(r -> r.port == 0 || r.port == port || (r.port == -1 && (port == 443 || port == 80)))
            .filter(r -> r.path.equals("/") || path.equals(r.path) || path.startsWith(r.path + "/"))
            .filter(r -> r.low != null ? ip != null && r.six == host.contains(":") && r.low.compareTo(ip) <= 0 && ip.compareTo(r.high) <= 0 : under(host, r.host))
            .max((a, b) -> Integer.compare(a.narrow, b.narrow));
    }

    /** *.shop.example is what is under it, and shop.example itself, as in the activity log of Flawtrail. */
    private static boolean under(String host, String rule) {
        return host.equals(rule) || (rule.startsWith("*.") && (host.endsWith(rule.substring(1)) || host.equals(rule.substring(2))));
    }

    private static Optional<Rule> read(Target t) {
        if (!KINDS.contains(t.kind())) return Optional.empty();
        // "https://api.example.com/v2 (OpenAPI attached)"
        String word = t.value().strip().split("[\\s,;]+", 2)[0].replaceFirst("[.,;)]+$", "");
        Matcher url = URL.matcher(word);
        if (url.matches()) {
            String host = hostOf(url.group(2));
            String path = path(url.group(3).replaceFirst("/?\\*$", ""));
            return !isHost(host) ? Optional.empty() : Optional.of(named(t, host, portOf(url.group(2), -1), path));
        }
        Rule range = range(t, word);
        if (range != null) return Optional.of(range);
        String host = hostOf(word.replaceFirst("/.*$", ""));
        String path = path(word.contains("/") ? word.substring(word.indexOf('/')).replaceFirst("/?\\*$", "") : "");
        return isHost(host) ? Optional.of(named(t, host, portOf(word.replaceFirst("/.*$", ""), 0), path)) : Optional.empty();
    }

    private static Rule named(Target t, String host, int port, String path) {
        BigInteger ip = ip(host);
        int narrow = (host.startsWith("*.") ? host.length() : 1000) + (path.equals("/") ? 0 : path.length()) + (port > 0 ? 1 : 0);
        return new Rule(t, host, host.contains(":"), ip, ip, port, path, narrow);
    }

    /** 10.0.4.0/24 and 10.0.4.10-20. */
    private static Rule range(Target t, String word) {
        Matcher r = RANGE.matcher(word);
        if (r.matches()) {
            BigInteger low = ip(r.group(1) + r.group(2));
            BigInteger high = ip(r.group(1) + r.group(3));
            return low == null || high == null ? null : new Rule(t, "", false, low, high, 0, "/", 500);
        }
        String[] net = word.split("/", 2);
        BigInteger base = net.length == 2 && net[1].matches("\\d{1,3}") ? ip(net[0]) : null;
        if (base == null) return null;
        int all = net[0].contains(":") ? 128 : 32;
        int size = Integer.parseInt(net[1]);
        if (size > all) return null;
        BigInteger rest = BigInteger.ONE.shiftLeft(all - size).subtract(BigInteger.ONE);
        return new Rule(t, "", all == 128, base.andNot(rest), base.or(rest), 0, "/", size);
    }

    /** Null: it is a name. */
    private static BigInteger ip(String host) {
        String s = host.replaceAll("^\\[|]$", "");
        boolean four = s.matches("\\d{1,3}(?:\\.\\d{1,3}){3}");
        // Only what can't be a name, or Java would ask the network.
        if (!four && !(s.contains(":") && s.matches("[0-9a-fA-F:.]+"))) return null;
        try {
            InetAddress a = InetAddress.getByName(s);
            return four || a instanceof Inet6Address ? new BigInteger(1, a.getAddress()) : null;
        } catch (UnknownHostException e) {
            return null;
        }
    }

    private static boolean isHost(String host) {
        return ip(host) != null || host.matches("(?:\\*\\.)?[a-z0-9_-]+(?:\\.[a-z0-9_-]+)*");
    }

    private static String hostOf(String authority) {
        String s = authority.replaceFirst("^.*@", "").toLowerCase(Locale.ROOT);
        if (s.startsWith("[")) return s.replaceFirst("].*$", "]");
        // Several colons are an IPv6 address without its brackets.
        return (s.indexOf(':') == s.lastIndexOf(':') ? s.replaceFirst(":\\d*$", "") : "[" + s + "]").replaceFirst("\\.$", "");
    }

    private static int portOf(String authority, int otherwise) {
        Matcher m = Pattern.compile("^(?:[^:\\[]*|.*])(?::(\\d{1,5}))$").matcher(authority.replaceFirst("^.*@", ""));
        return m.matches() ? Integer.parseInt(m.group(1)) : otherwise;
    }

    private static String path(String raw) {
        String s = raw.replaceFirst("/+$", "");
        return s.isEmpty() ? "/" : s.startsWith("/") ? s : "/" + s;
    }
}
