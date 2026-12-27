package com.flawtrail.burp.signin;

import com.flawtrail.burp.api.Json;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.Map;

/** What a connection is held with: a key for an hour, and one to get the next. */
public record Keys(String clientId, String access, String refresh, Instant until) {
    public Keys {
        // As it is kept, so that what comes back is the same.
        until = until.truncatedTo(ChronoUnit.SECONDS);
    }

    String write() {
        Map<String, Object> all = new LinkedHashMap<>();
        all.put("client", clientId);
        all.put("access", access);
        all.put("refresh", refresh);
        all.put("until", until.getEpochSecond());
        return Json.write(all);
    }

    /** Null: it isn't one of ours. */
    static Keys read(String text) {
        try {
            Json k = Json.parse(text);
            Keys keys = new Keys(k.get("client").text(), k.get("access").text(), k.get("refresh").text(), Instant.ofEpochSecond(k.get("until").number(0)));
            return keys.clientId.isEmpty() || keys.refresh.isEmpty() ? null : keys;
        } catch (Json.BadJson e) {
            return null;
        }
    }

    /** Never the keys: this ends up in errors. */
    @Override
    public String toString() {
        return "Keys until " + until;
    }
}
