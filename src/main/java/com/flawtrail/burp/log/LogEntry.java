package com.flawtrail.burp.log;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * One line of the activity log: what one tool of Burp sent to one host in some minutes.
 * `examples` are methods and paths. There is no place in it for a body, a header or a query.
 */
public record LogEntry(String key, String tool, String target, Instant first, Instant last, int requests, List<String> examples) {
    /** As people read it, in Flawtrail too. */
    public String description() {
        String count = requests == 1 ? "1 request" : String.format(Locale.ROOT, "%,d requests", requests);
        if (examples.isEmpty()) return count + ".";
        return count + (requests > examples.size() ? ", such as:\n" : ":\n") + String.join("\n", examples);
    }

    public Map<String, Object> json() {
        Map<String, Object> all = new LinkedHashMap<>();
        all.put("key", key);
        all.put("startedAt", first.toString());
        all.put("endedAt", last.toString());
        all.put("tool", tool);
        all.put("target", target);
        all.put("description", description());
        return all;
    }
}
