package com.flawtrail.burp.proof;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** Long bodies, cut to what somebody will read, with a note where something is missing. */
public final class Cut {
    /** A place in a body that has to stay, such as what a scanner points at. */
    public record Place(int from, int to) {}

    private Cut() {}

    /** At most `limit` characters of the body, and the notes. `more` were never read. */
    public static String body(String body, long more, int limit, List<Place> keep) {
        if (more == 0 && body.length() <= limit) return body;
        List<Place> parts = parts(body.length(), limit, keep);
        StringBuilder out = new StringBuilder();
        int at = 0;
        for (Place part : parts) {
            if (part.from > at) out.append(at == 0 ? "" : "\n").append(note(part.from - at)).append('\n');
            // Not in the middle of a character.
            int from = part.from > 0 && Character.isLowSurrogate(body.charAt(part.from)) ? part.from + 1 : part.from;
            int to = part.to < body.length() && Character.isLowSurrogate(body.charAt(part.to)) ? part.to - 1 : part.to;
            out.append(body, from, Math.max(from, to));
            at = to;
        }
        long rest = body.length() - at + more;
        if (rest > 0) out.append('\n').append(note(rest));
        return out.toString();
    }

    private static String note(long left) {
        return String.format(Locale.ROOT, "[… %,d characters left out]", left);
    }

    /** The beginning, and what is around the places that lie further on. */
    private static List<Place> parts(int length, int limit, List<Place> keep) {
        List<Place> far = keep.stream().filter(p -> p.from < length && p.to > limit).sorted((a, b) -> Integer.compare(a.from, b.from)).limit(4).toList();
        if (far.isEmpty()) return List.of(new Place(0, Math.min(limit, length)));
        int each = limit / (far.size() + 1);
        List<Place> all = new ArrayList<>(List.of(new Place(0, Math.min(each, length))));
        for (Place p : far) {
            int size = Math.min(p.to, length) - p.from;
            int around = Math.max(0, each - size) / 2;
            int from = Math.max(0, p.from - around);
            int to = Math.min(length, Math.min(from + each, Math.max(p.to, from) + around));
            Place last = all.getLast();
            if (from <= last.to) all.set(all.size() - 1, new Place(last.from, Math.max(last.to, to)));
            else all.add(new Place(from, to));
        }
        return all;
    }
}
