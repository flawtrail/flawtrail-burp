package com.flawtrail.burp.api;

import java.util.List;
import java.util.Optional;

/** One test: what is in scope, which systems it covers, and what was found so far. */
public record Engagement(String id, String code, String title, boolean takesWork, List<Target> in, List<Target> out, List<Tested> systems, List<Known> findings) {
    /** One line of the scope, as somebody wrote it. */
    public record Target(String kind, String value, String notes) {}

    /** A system that is tested. */
    public record Tested(String key, String name, String url) {
        @Override
        public String toString() {
            return name;
        }
    }

    /** A finding that is there. `ref` is empty until somebody accepted it. */
    public record Known(String id, String ref, String title, String severity, String state, String fingerprint) {
        /** What people call it: F-07, or that it is still in triage. */
        public String called() {
            return ref.isEmpty() ? "“" + title + "”" : ref;
        }
    }

    /** In a list of engagements. */
    public record Short(String id, String code, String title) {}

    public String name() {
        return code + " " + title;
    }

    public Optional<Known> finding(String fingerprint) {
        // One that is still worked on comes before one that is done.
        return findings.stream().filter(f -> !fingerprint.isEmpty() && f.fingerprint.equals(fingerprint)).min((a, b) -> Boolean.compare(done(a), done(b)));
    }

    private static boolean done(Known f) {
        return f.state.equals("ready");
    }
}
