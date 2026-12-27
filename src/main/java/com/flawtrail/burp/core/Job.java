package com.flawtrail.burp.core;

import com.flawtrail.burp.api.NewFinding;
import com.flawtrail.burp.api.Proof;
import com.flawtrail.burp.signin.Address;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * Something on its way to Flawtrail. It remembers how far it came, so that sending it again
 * after a broken connection doesn't make a second finding or the same proof twice.
 */
public final class Job {
    /** Who sends it and where to. After connecting somewhere else, or as somebody else, it waits. */
    public record Owner(Address address, String person) {}

    public enum State {
        SENDING,
        /** Nobody answered. It is tried again automatically. */
        WAITING,
        SENT,
        /** It won't work as it is. */
        REFUSED,
    }

    final String key = UUID.randomUUID().toString();
    final Owner owner;
    final String engagementId;
    private final String engagementCode;
    /** Null: only proof, for the finding with `findingId`. */
    final NewFinding finding;
    final List<Proof> proof;
    final List<String> targets;
    private final String title;

    String findingId;
    /** How many pieces of proof are there already. */
    int done;
    /** The last piece may have arrived, though nobody said so. */
    boolean unsure;
    /** The proof that the finding had before. Null: nobody looked yet. */
    Set<String> before;

    private volatile State state = State.SENDING;
    private volatile String said = "";
    private volatile String sentAs = "";
    private volatile boolean there;
    private volatile boolean stopped;

    private Job(Owner owner, String engagementId, String engagementCode, String title, NewFinding finding, String findingId, List<Proof> proof, List<String> targets) {
        this.owner = owner;
        this.engagementId = engagementId;
        this.engagementCode = engagementCode;
        this.title = title;
        this.finding = finding;
        this.findingId = findingId;
        this.proof = new ArrayList<>(proof.subList(0, Math.min(proof.size(), Proof.ON_ONE_FINDING)));
        this.targets = targets;
    }

    /** A new finding. It gets a mark, by which it is known again when the connection breaks. */
    public static Job finding(Owner owner, String engagementId, String engagementCode, NewFinding f, List<Proof> proof) {
        String mark = f.fingerprint().isEmpty() ? "burp-" + UUID.randomUUID() : f.fingerprint();
        NewFinding marked = new NewFinding(f.title(), f.severity(), f.cvss(), f.system(), f.targets(), f.description(), f.fix(), mark);
        return new Job(owner, engagementId, engagementCode, f.title(), marked, null, proof, f.targets());
    }

    /** Proof and targets for a finding that is there. */
    public static Job proof(Owner owner, String engagementId, String engagementCode, String findingId, String title, List<Proof> proof, List<String> targets) {
        return new Job(owner, engagementId, engagementCode, title, null, findingId, proof, targets);
    }

    /** They took it off the list. What arrived already stays there. */
    void stop() {
        stopped = true;
    }

    boolean isStopped() {
        return stopped;
    }

    void is(State state, String said) {
        this.said = said;
        this.state = state;
    }

    void is(String ref, boolean there) {
        this.sentAs = ref;
        this.there = there;
    }

    /** Lets go of the requests: they are in Flawtrail now. */
    void letGo() {
        proof.clear();
    }

    public State state() {
        return state;
    }

    /** What came of it, for the person. */
    public String said() {
        return said;
    }

    public String title() {
        return title;
    }

    public String engagementCode() {
        return engagementCode;
    }

    public String engagementId() {
        return engagementId;
    }

    /** Empty as long as nobody knows. */
    public String findingId() {
        return findingId == null ? "" : findingId;
    }

    /** F-07, or empty while it is in triage. */
    public String ref() {
        return sentAs;
    }

    /** Some of it is in Flawtrail already. */
    public boolean isPartlyThere() {
        return finding == null ? done > 0 : findingId != null;
    }

    /** The finding was there before. */
    public boolean wasThere() {
        return there;
    }

    static Set<String> set() {
        return new HashSet<>();
    }
}
