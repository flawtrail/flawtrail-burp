package com.flawtrail.burp.api;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** A request and its response as evidence. `note` is shown under them. */
public record Proof(String caption, String request, String response, String note) {
    /** What the server takes, of each. */
    public static final int LONGEST = 64 * 1024;
    public static final int LONGEST_CAPTION = 300;
    /** In one call, and on one finding. */
    public static final int IN_ONE_CALL = 10;
    public static final int ON_ONE_FINDING = 50;

    /** As the server keeps it. */
    public String captionAsSent() {
        return cut(caption.strip(), LONGEST_CAPTION);
    }

    private Map<String, Object> json() {
        Map<String, Object> all = new LinkedHashMap<>();
        boolean http = !request.isBlank() || !response.isBlank();
        all.put("kind", http ? "http" : "text");
        all.put("caption", captionAsSent());
        if (http) {
            all.put("request", cut(request, LONGEST));
            all.put("response", cut(response, LONGEST));
        }
        if (!note.isBlank()) all.put("body", cut(note, LONGEST));
        return all;
    }

    static List<Map<String, Object>> json(List<Proof> all) {
        return all.stream().map(Proof::json).toList();
    }

    static String cut(String s, int longest) {
        if (s.length() <= longest) return s;
        // Not in the middle of a character.
        int end = Character.isHighSurrogate(s.charAt(longest - 2)) ? longest - 2 : longest - 1;
        return s.substring(0, end) + "…";
    }
}
