package com.flawtrail.burp.signin;

import com.flawtrail.burp.api.Problem;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;
import java.util.Set;

/** The address people open Flawtrail at, such as https://pentest.example.com, without a path. */
public final class Address {
    private static final Set<String> THIS_COMPUTER = Set.of("localhost", "127.0.0.1", "[::1]");

    private final String origin;

    private Address(String origin) {
        this.origin = origin;
    }

    /** Reads what somebody typed or pasted. A link to a page in Flawtrail is fine too. */
    public static Address read(String typed) throws Problem {
        String text = typed == null ? "" : typed.strip();
        if (text.isEmpty()) throw Problem.no("Write the address you open Flawtrail at, such as https://pentest.example.com.");
        if (!text.matches("(?i)[a-z][a-z0-9+.-]*://.*")) {
            String host = text.replaceFirst("[/?#].*$", "").replaceFirst(":\\d+$", "").toLowerCase(Locale.ROOT);
            text = (THIS_COMPUTER.contains(host) ? "http://" : "https://") + text;
        }
        URI uri;
        try {
            // Only up to the path: the rest may have characters that no address has.
            uri = new URI(text.replaceFirst("(?i)^([a-z][a-z0-9+.-]*://[^/?#\\\\]*).*$", "$1"));
        } catch (URISyntaxException e) {
            throw notOne();
        }
        String scheme = String.valueOf(uri.getScheme()).toLowerCase(Locale.ROOT);
        if (uri.getHost() == null || uri.getUserInfo() != null || uri.getPort() == 0 || uri.getPort() > 65535) throw notOne();
        String host = uri.getHost().toLowerCase(Locale.ROOT);
        if (!scheme.equals("https") && !scheme.equals("http")) throw notOne();
        if (scheme.equals("http") && !THIS_COMPUTER.contains(host)) {
            throw Problem.no("Use https://. Without it, anybody on the way can read your findings and take your key.");
        }
        int usual = scheme.equals("https") ? 443 : 80;
        return new Address(scheme + "://" + host + (uri.getPort() < 0 || uri.getPort() == usual ? "" : ":" + uri.getPort()));
    }

    private static Problem notOne() {
        return Problem.no("That isn't an address. It looks like https://pentest.example.com.");
    }

    public String origin() {
        return origin;
    }

    /** `path` starts with a slash. */
    public URI at(String path) {
        return URI.create(origin + path);
    }

    /** What keys are asked for: the REST API, and not the one for AI agents. */
    public String resource() {
        return origin + "/api/v1";
    }

    /** Whether a full address is here. */
    public boolean covers(String address) {
        return address.startsWith(origin + "/");
    }

    @Override
    public String toString() {
        return origin;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof Address a && a.origin.equals(origin);
    }

    @Override
    public int hashCode() {
        return origin.hashCode();
    }
}
