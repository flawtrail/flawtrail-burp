package com.flawtrail.burp.api;

import java.net.URI;

/** What an answer means for the person. */
public final class Replies {
    private Replies() {}

    public static Http.Answer send(Http http, Http.Call call) throws Problem {
        try {
            return http.send(call);
        } catch (Http.NoAnswer e) {
            // Reading changes nothing, so then there is nothing to be unsure of.
            throw new Problem(Problem.Kind.LATER, e.getMessage(), !call.method().equals("GET"));
        }
    }

    /** The JSON of an answer that went well. */
    public static Json json(Http.Answer a) throws Problem {
        if (a.status() / 100 != 2) throw problemIn(a);
        try {
            return Json.parse(a.body());
        } catch (Json.BadJson e) {
            throw Problem.no("That answer isn't from Flawtrail. A proxy or a sign-in page of your network may stand between.");
        }
    }

    public static Problem problemIn(Http.Answer a) {
        String said = said(a);
        int status = a.status();
        if (status == 401) return new Problem(Problem.Kind.SIGNED_OUT, "The connection has ended. Press Connect to sign in again.");
        if (status == 429) return new Problem(Problem.Kind.LATER, "Flawtrail asks to slow down. It goes on in a minute.");
        if (status == 413) return Problem.no("That is too much to send at once. Leave out some requests, or cut long bodies.");
        if (status / 100 == 3) return Problem.no("Flawtrail sends Burp on to another address" + whereTo(a) + ". Disconnect, and connect to that one.");
        if (status == 502 || status == 503 || status == 504) return new Problem(Problem.Kind.LATER, "Flawtrail can't be reached right now (" + status + ").", true);
        if (status >= 500) return Problem.no("Something went wrong in Flawtrail (" + status + "). Try again. If it stays, whoever runs it finds why in its log.");
        return Problem.no(said.isEmpty() ? "Flawtrail didn't take it (" + status + ")." : said);
    }

    /** What OAuth calls an error, such as invalid_grant. "" for none. */
    public static String oauthError(Http.Answer a) {
        try {
            return a.status() / 100 == 2 ? "" : Json.parse(a.body()).get("error").text();
        } catch (Json.BadJson e) {
            return "";
        }
    }

    private static String said(Http.Answer a) {
        try {
            Json json = Json.parse(a.body());
            for (String name : new String[] {"statusMessage", "error_description", "message"}) {
                String text = plain(json.get(name).text());
                if (!text.isEmpty()) return text;
            }
        } catch (Json.BadJson e) {
            // Another server, such as a proxy, with a page of its own.
        }
        return "";
    }

    /** Words of a server on one line, not too many of them. */
    public static String plain(String text) {
        String one = text.replaceAll("[\\p{C}\\s]+", " ").strip();
        return one.length() > 400 ? one.substring(0, 399) + "…" : one;
    }

    /** ": https://…", when a redirect says where to. */
    public static String whereTo(Http.Answer a) {
        try {
            URI to = URI.create(a.header("location"));
            return to.getHost() == null ? "" : ": " + to.getScheme() + "://" + to.getRawAuthority();
        } catch (IllegalArgumentException e) {
            return "";
        }
    }
}
