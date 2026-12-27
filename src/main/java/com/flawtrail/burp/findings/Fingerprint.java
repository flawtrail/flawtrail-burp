package com.flawtrail.burp.findings;

import java.net.URI;
import java.util.Arrays;
import java.util.Locale;
import java.util.stream.Collectors;

/** The mark by which Flawtrail knows the same issue again. */
public final class Fingerprint {
    /** What Burp gives every issue that an extension reports, whatever it is about. */
    private static final int FROM_AN_EXTENSION = 0x08000000;

    private Fingerprint() {}

    /**
     * For an issue of Burp's scanner. It is the one that an import of Burp's XML gives the same
     * issue in Flawtrail, so that it doesn't matter which way it came.
     */
    public static String ofIssue(int type, String name, String host) {
        String rule = type == FROM_AN_EXTENSION ? type + " " + name : String.valueOf(type);
        return of("burp", rule, host);
    }

    /** As packages/core/src/security/finding.ts in Flawtrail counts it. */
    static String of(String... parts) {
        String s = Arrays.stream(parts).map(p -> p.strip().toLowerCase(Locale.ROOT)).collect(Collectors.joining("|"));
        int h1 = 0x811c9dc5;
        int h2 = 0x01000193;
        for (int i = 0; i < s.length(); i++) {
            h1 = (h1 ^ s.charAt(i)) * 0x01000193;
            h2 = (h2 ^ s.charAt(i)) * 0x5bd1e995;
        }
        return String.format("%08x%08x", h1, h2);
    }

    /** "https://portal.example:8443", in small letters and without the usual port. */
    public static String hostOf(String url) {
        try {
            URI u = URI.create(url.replaceFirst("[/?#\\\\]*$", "").replaceFirst("^([a-zA-Z]+://[^/?#\\\\]*).*$", "$1"));
            if (u.getHost() == null) return "";
            String scheme = u.getScheme().toLowerCase(Locale.ROOT);
            boolean usual = u.getPort() < 0 || u.getPort() == (scheme.equals("https") ? 443 : 80);
            return scheme + "://" + u.getHost().toLowerCase(Locale.ROOT) + (usual ? "" : ":" + u.getPort());
        } catch (IllegalArgumentException e) {
            return "";
        }
    }
}
