package com.flawtrail.burp.api;

import com.flawtrail.burp.api.Engagement.Known;
import com.flawtrail.burp.log.LogEntry;
import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/** The calls to Flawtrail's REST API that this extension makes. Each waits for its answer. */
public final class Flawtrail {
    /** Adds the key and sends it. */
    public interface Door {
        Http.Answer send(Http.Call call) throws Problem;
    }

    /** What came of a finding. `there`: it was there before, and `message` says what was added. */
    public record Sent(String findingId, String ref, boolean there, String message) {}

    /** What a finding has already. */
    public record Has(List<String> targets, List<Piece> proof) {
        public record Piece(String id, String caption) {}
    }

    private final Function<String, URI> at;
    private final Door door;

    /** `at` gives the full address of a path. */
    public Flawtrail(Function<String, URI> at, Door door) {
        this.at = at;
        this.door = door;
    }

    private Json get(String path) throws Problem {
        return Replies.json(door.send(new Http.Call("GET", at.apply("/api/v1" + path), Map.of("Accept", "application/json"), null)));
    }

    private Json post(String path, Object body) throws Problem {
        return Replies.json(door.send(new Http.Call("POST", at.apply("/api/v1" + path), Map.of("Accept", "application/json", "Content-Type", "application/json"), Json.write(body))));
    }

    /** Only what ids look like: they become part of an address. */
    private static String id(String id) throws Problem {
        if (!id.matches("[\\w-]{1,64}")) throw Problem.no("Flawtrail gave an id that can't be used.");
        return id;
    }

    public Me me() throws Problem {
        Json me = get("/me");
        Json with = me.get("connection");
        String person = with.get("person").get("name").text();
        return new Me(with.get("person").get("id").text(), Replies.plain(person.isEmpty() ? me.get("name").text() : person), me.get("token").get("scope").text().equals("write"), with.get("direct").isTrue());
    }

    /** Those that take work now. */
    public List<Engagement.Short> engagements() throws Problem {
        return get("/engagements").list().stream()
            .filter(e -> e.get("acceptsSubmissions").isTrue())
            .map(e -> new Engagement.Short(e.get("id").text(), Replies.plain(e.get("code").text()), Replies.plain(e.get("title").text())))
            .toList();
    }

    public Engagement engagement(String id) throws Problem {
        Json e = get("/engagements/" + id(id));
        return new Engagement(
            e.get("id").text(),
            Replies.plain(e.get("code").text()),
            Replies.plain(e.get("title").text()),
            e.get("acceptsSubmissions").isTrue(),
            targets(e.get("scope").get("in")),
            targets(e.get("scope").get("out")),
            e.get("systems").list().stream().map(s -> new Engagement.Tested(s.get("key").text(), Replies.plain(s.get("name").text()), s.get("url").text())).toList(),
            e.get("findings").list().stream()
                .map(f -> new Known(f.get("id").text(), Replies.plain(f.get("ref").text()), Replies.plain(f.get("title").text()), f.get("severity").text(), f.get("state").text(), f.get("fingerprint").text()))
                .toList());
    }

    private static List<Engagement.Target> targets(Json list) {
        return list.list().stream().map(t -> new Engagement.Target(t.get("kind").text(), Replies.plain(t.get("value").text()), Replies.plain(t.get("notes").text()))).toList();
    }

    public Has has(String findingId) throws Problem {
        Json f = get("/findings/" + id(findingId));
        return new Has(f.get("affected").texts(), f.get("evidence").list().stream().map(e -> new Has.Piece(e.get("id").text(), e.get("caption").text())).toList());
    }

    /** At most ten pieces of proof. More go with addProof. */
    public Sent submit(String engagementId, NewFinding finding, List<Proof> proof) throws Problem {
        Json a = post("/engagements/" + id(engagementId) + "/findings", finding.json(proof));
        String findingId = a.get("findingId").text();
        if (findingId.isEmpty()) throw Problem.no("Flawtrail didn't say what became of it. Look in the engagement.");
        return new Sent(findingId, Replies.plain(a.get("ref").text()), a.get("merged").isTrue(), Replies.plain(a.get("message").text()));
    }

    /** At most ten at a time, and at least one. */
    public void addProof(String findingId, List<Proof> proof, List<String> targets) throws Problem {
        post("/findings/" + id(findingId) + "/evidence", Map.of("evidence", Proof.json(proof), "affected", NewFinding.targets(targets)));
    }

    /** At most 200 at a time. Sending one again adds nothing. */
    public void log(String engagementId, List<LogEntry> entries) throws Problem {
        post("/engagements/" + id(engagementId) + "/log", Map.of("entries", entries.stream().map(LogEntry::json).toList()));
    }

    /** The page of a finding. */
    public URI page(String engagementId, String findingId) throws Problem {
        return at.apply("/engagements/" + id(engagementId) + "/findings/" + id(findingId));
    }
}
