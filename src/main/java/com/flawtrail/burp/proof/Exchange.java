package com.flawtrail.burp.proof;

import com.flawtrail.burp.api.Proof;
import java.net.URI;
import java.util.List;

/**
 * A request and what was answered, taken out of Burp. `status` is 0 without an answer. The
 * places are what somebody selected or a scanner points at, in the bodies.
 */
public record Exchange(String method, String url, int status, HttpText request, HttpText response, List<Cut.Place> inRequest, List<Cut.Place> inResponse) {
    /** Enough to read, and seldom more than the proof needs. */
    public static final int BODY = 16_000;
    /** All that fits, with room for the notes. */
    public static final int LONGEST_BODY = Proof.LONGEST - 300;

    /** One side of it as it will be sent. */
    public record Side(String text, List<String> hidden, boolean cut) {}

    public Side request(boolean hide, boolean allOfIt) {
        return side(request, inRequest, hide, allOfIt);
    }

    public Side response(boolean hide, boolean allOfIt) {
        return side(response, inResponse, hide, allOfIt);
    }

    private static Side side(HttpText message, List<Cut.Place> keep, boolean hide, boolean allOfIt) {
        if (message.isEmpty()) return new Side("", List.of(), false);
        StripHttp.Stripped head = hide ? StripHttp.strip(message.head()) : new StripHttp.Stripped(message.head(), List.of());
        int room = Math.max(1000, LONGEST_BODY - head.text().length());
        int limit = allOfIt ? room : Math.min(room, BODY);
        String body = Cut.body(message.body(), message.more(), limit, keep);
        return new Side(head.text() + (body.isEmpty() ? "" : "\n\n" + body), head.removed(), message.body().length() + message.more() > limit);
    }

    /** "GET /api/orders/7, answered 200". */
    public String caption() {
        return method + " " + path() + (status == 0 ? "" : ", answered " + status);
    }

    /** "GET https://shop.example/api/orders/7": what is affected, without the values that were tried. */
    public String target() {
        return (method + " " + withoutQuery(url)).strip();
    }

    private String path() {
        try {
            String path = URI.create(withoutQuery(url)).getRawPath();
            return path == null || path.isEmpty() ? "/" : path;
        } catch (IllegalArgumentException e) {
            return withoutQuery(url).replaceFirst("^[a-z]+://[^/]*", "");
        }
    }

    public static String withoutQuery(String url) {
        return url.replaceFirst("[?#].*$", "");
    }
}
