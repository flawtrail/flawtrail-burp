package com.flawtrail.burp.log;

import com.flawtrail.burp.findings.Fingerprint;
import com.flawtrail.burp.proof.Exchange;
import com.flawtrail.burp.proof.Secrets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Sums up what Burp sends, for the activity log of an engagement: which tool, to which host,
 * from when to when, how many, and a few paths. A request is looked at while it passes and
 * never kept.
 */
public final class ActivityLog {
    public static final Duration EVERY = Duration.ofMinutes(10);
    private static final int EXAMPLES = 5;
    /** After so many requests nobody looks for more examples. */
    private static final int LOOKED = 200;
    /** Tools and hosts at the same time. A scan of more than that is one line for the rest. */
    private static final int LINES = 150;
    /** Lines that couldn't be sent yet. */
    private static final int WAITING = 2000;
    private static final Pattern UUID_LIKE = Pattern.compile("(?i)[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}");
    /** Long, with letters and numbers in it: more likely a token than a name. */
    private static final Pattern RANDOM = Pattern.compile("(?=[^/]*\\d)(?=[^/]*[A-Za-z])[\\w.~%=+-]{24,}");

    private record Where(String tool, String host) {}

    private static final class Sum {
        final String key;
        final Instant first;
        Instant last;
        int requests;
        final Set<String> examples = new LinkedHashSet<>();

        Sum(String key, Instant first) {
            this.key = key;
            this.first = first;
        }
    }

    private final String session = UUID.randomUUID().toString();
    private final Map<Where, Sum> now = new LinkedHashMap<>();
    private final List<LogEntry> waiting = new ArrayList<>();
    private int lines;

    /** One request on its way out. `url` may have a query: it is left out here. */
    public synchronized void saw(String tool, String method, String url, Instant at) {
        String host = Fingerprint.hostOf(url);
        if (host.isEmpty()) return;
        Where where = new Where(tool, host);
        if (now.size() >= LINES && !now.containsKey(where)) where = new Where(tool, "more than " + LINES + " hosts");
        Sum sum = now.computeIfAbsent(where, w -> new Sum(session + "-" + ++lines, at));
        // Threads of Burp don't come in order.
        if (sum.last == null || at.isAfter(sum.last)) sum.last = at;
        sum.requests++;
        if (sum.examples.size() < EXAMPLES && sum.requests <= LOOKED) sum.examples.add(example(method, url));
    }

    /** "GET /reset/…": the path without what looks like a secret. */
    static String example(String method, String url) {
        String path = Exchange.withoutQuery(url).replaceFirst("^[a-zA-Z]+://[^/]*", "");
        List<String> parts = new ArrayList<>();
        for (String part : path.split("/", -1)) parts.add(!UUID_LIKE.matcher(part).matches() && RANDOM.matcher(part).matches() ? "…" : part.replaceFirst(";.*$", ""));
        String text = Secrets.takeOut(method.replaceAll("[^\\w-]", "") + " " + (path.isEmpty() ? "/" : String.join("/", parts))).text();
        return text.length() > 150 ? text.substring(0, 149) + "…" : text;
    }

    /** What would be sent now, the newest last. */
    public synchronized List<LogEntry> preview() {
        List<LogEntry> all = new ArrayList<>(waiting);
        now.forEach((where, sum) -> all.add(entry(where, sum)));
        return all;
    }

    private static LogEntry entry(Where where, Sum sum) {
        return new LogEntry(sum.key, where.tool, where.host, sum.first, sum.last, sum.requests, List.copyOf(sum.examples));
    }

    /** What is ready to go. It stays here until `sent` says that it arrived. */
    public synchronized List<LogEntry> close() {
        now.forEach((where, sum) -> waiting.add(entry(where, sum)));
        now.clear();
        if (waiting.size() > WAITING) waiting.subList(0, waiting.size() - WAITING).clear();
        return List.copyOf(waiting);
    }

    public synchronized void sent(Collection<LogEntry> entries) {
        leaveOut(entries.stream().map(LogEntry::key).toList());
    }

    /** They don't want these in the log. */
    public synchronized void leaveOut(Collection<String> keys) {
        waiting.removeIf(e -> keys.contains(e.key()));
        now.values().removeIf(sum -> keys.contains(sum.key));
    }

    public synchronized void clear() {
        waiting.clear();
        now.clear();
    }
}
