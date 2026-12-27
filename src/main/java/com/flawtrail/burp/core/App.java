package com.flawtrail.burp.core;

import com.flawtrail.burp.api.Engagement;
import com.flawtrail.burp.api.Flawtrail;
import com.flawtrail.burp.api.Http;
import com.flawtrail.burp.api.Me;
import com.flawtrail.burp.api.Problem;
import com.flawtrail.burp.findings.ScopeCheck;
import com.flawtrail.burp.log.ActivityLog;
import com.flawtrail.burp.log.LogEntry;
import com.flawtrail.burp.signin.Address;
import com.flawtrail.burp.signin.KeyLock;
import com.flawtrail.burp.signin.KeyStore;
import com.flawtrail.burp.signin.Keys;
import com.flawtrail.burp.signin.PasswordStores;
import com.flawtrail.burp.signin.Session;
import com.flawtrail.burp.signin.SignIn;
import java.net.URI;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.function.Predicate;

/**
 * The extension without its window and without Burp: who is connected, which engagement they
 * work in, what is on its way, and the activity log. What takes time runs in the background,
 * and `listen` hears that something changed.
 */
public final class App implements AutoCloseable {
    private static final long LOOK_SECONDS = 30;

    /** What it needs from outside. `inBurpsScope` is Burp's own target scope. */
    public record Parts(Http http, KeyStore store, KeyLock lock, Settings person, Settings project, Consumer<URI> browser, Predicate<String> inBurpsScope, Clock clock, Consumer<Throwable> tell) {}

    public enum Phase {
        OUT,
        /** The browser is open, and we wait for Allow. */
        CONNECTING,
        /** Looking who it is. */
        LOOKING,
        IN,
    }

    /**
     * How it stands. `me` is null while nobody answered yet. `page` is the page with Allow.
     * `kept` says where the key is, and `problem` what went wrong last.
     */
    public record State(Phase phase, String address, URI page, Me me, String kept, boolean keptForLater, List<Engagement.Short> choices, Engagement engagement, String problem) {
        State with(Phase phase, String problem) {
            return new State(phase, address, page, me, kept, keptForLater, choices, engagement, problem);
        }

        State with(Engagement engagement) {
            return new State(phase, address, page, me, kept, keptForLater, choices, engagement, "");
        }

        public boolean canSend() {
            return phase == Phase.IN && engagement != null && me != null && me.canWrite() && engagement.takesWork();
        }
    }

    /** The log of an engagement they turned away from, with lines that still have to go. */
    private record Logged(Job.Owner owner, String engagementId, ActivityLog log) {}

    private final Parts parts;
    private final Background background;
    private final List<Runnable> listeners = new CopyOnWriteArrayList<>();
    private final Outbox outbox;
    private final List<Logged> earlier = new CopyOnWriteArrayList<>();

    private volatile State state;
    private volatile SignIn signIn;
    private volatile Session session;
    private volatile Flawtrail flawtrail;
    private volatile ScopeCheck scope;

    private volatile ActivityLog log = new ActivityLog();
    private volatile boolean logging;
    private volatile Instant logSent;
    private volatile String logProblem = "";

    public App(Parts parts) {
        this.parts = parts;
        background = new Background(parts.tell);
        state = new State(Phase.OUT, parts.person.get("address"), null, null, "", false, List.of(), null, "");
        logSent = parts.clock.instant();
        outbox = new Outbox(new Outbox.Line() {
            @Override
            public Job.Owner owner() {
                return App.this.owner();
            }

            @Override
            public Flawtrail flawtrail() {
                return flawtrail;
            }

            @Override
            public void ended(Problem why) {
                App.this.ended(why);
            }
        }, background, this::changed);
    }

    // What others see

    public State state() {
        return state;
    }

    public Outbox outbox() {
        return outbox;
    }

    /** Called on any thread, after anything changed. */
    public void listen(Runnable changed) {
        listeners.add(changed);
    }

    private void changed() {
        listeners.forEach(Runnable::run);
    }

    private void now(State next) {
        state = next;
        changed();
    }

    /** Null while nobody is connected, or nobody knows who it is. */
    public Job.Owner owner() {
        Session s = session;
        Me me = state.me;
        return s == null || me == null ? null : new Job.Owner(s.address(), me.personId() + me.name());
    }

    /** The page of a finding, to open in the browser. */
    public Optional<URI> pageOf(Job job) {
        Session s = session;
        try {
            return s == null || job.findingId().isEmpty() ? Optional.empty() : Optional.of(new Flawtrail(s.address()::at, null).page(job.engagementId(), job.findingId()));
        } catch (Problem e) {
            return Optional.empty();
        }
    }

    public void open(URI page) {
        background.run(() -> parts.browser.accept(page));
    }

    public Optional<String> scopeWarning(String url) {
        ScopeCheck now = scope;
        return now == null ? Optional.empty() : now.warning(url);
    }

    /** Runs something that may take a while. */
    public void later(Runnable task) {
        background.run(task);
    }

    // Connecting

    /** When Burp starts: goes on with the connection of the last time. */
    public void start() {
        background.every(LOOK_SECONDS, this::look);
        String last = state.address;
        if (last.isEmpty()) return;
        now(state.with(Phase.LOOKING, ""));
        background.run(() -> {
            try {
                Address address = Address.read(last);
                Optional<Keys> keys = parts.store.read(address);
                if (keys.isEmpty()) now(state.with(Phase.OUT, ""));
                else enter(address, parts.store, keys.get());
            } catch (Problem e) {
                now(state.with(Phase.OUT, ""));
            } catch (KeyStore.Unusable e) {
                now(state.with(Phase.OUT, "The key of the last time can't be read. " + e.getMessage() + " Press Connect to sign in again."));
            }
        });
    }

    /** `typed` is the address as they wrote it. */
    public void connect(String typed) {
        if (state.phase == Phase.CONNECTING) return;
        SignIn now = new SignIn(parts.http, parts.clock);
        signIn = now;
        now(new State(Phase.CONNECTING, typed.strip(), null, null, "", false, List.of(), null, ""));
        background.run(() -> {
            try {
                Address address = Address.read(typed);
                Keys keys = now.run(address, page -> {
                    now(new State(Phase.CONNECTING, address.origin(), page, null, "", false, List.of(), null, ""));
                    parts.browser.accept(page);
                });
                parts.person.set("address", address.origin());
                enter(address, keep(address, keys), keys);
            } catch (Problem e) {
                // Whoever stopped it knows that.
                now(state.with(Phase.OUT, now.isStopped() ? "" : e.getMessage()));
            }
        });
    }

    public void stopConnecting() {
        SignIn now = signIn;
        if (now != null) now.stop();
    }

    /** Puts the keys in the password store, and ends the connection that was in there. */
    private KeyStore keep(Address address, Keys keys) {
        Optional<Keys> old = Optional.empty();
        try (KeyLock.Held held = parts.lock.take()) {
            try {
                old = parts.store.read(address);
            } catch (KeyStore.Unusable e) {
                // Then there is nothing to end either.
            }
            parts.store.save(address, keys);
            return parts.store;
        } catch (KeyStore.Unusable e) {
            KeyStore memory = new PasswordStores.Memory();
            try {
                memory.save(address, keys);
            } catch (KeyStore.Unusable never) {
                throw new IllegalStateException(never);
            }
            now(new State(state.phase, state.address, null, null, e.getMessage(), false, List.of(), null, ""));
            return memory;
        } finally {
            old.ifPresent(o -> background.run(() -> {
                try {
                    Session.revoke(parts.http, address, o);
                } catch (Problem e) {
                    // It ends by itself, on the day they chose.
                }
            }));
        }
    }

    private void enter(Address address, KeyStore store, Keys keys) {
        Session s = new Session(parts.http, address, store, parts.lock, parts.clock, keys);
        String kept = s.isKept() ? "The key is " + s.place() + "." : "Your key is kept only until Burp closes, because this computer's password store can't be used. " + state.kept;
        session = s;
        flawtrail = new Flawtrail(address::at, s::send);
        now(new State(Phase.LOOKING, address.origin(), null, null, kept, s.isKept(), List.of(), null, ""));
        whoIsIt(s);
    }

    /** Asks who they are, and for the engagement they worked in the last time. */
    private void whoIsIt(Session s) {
        Flawtrail f = flawtrail;
        try {
            Me me = f.me();
            List<Engagement.Short> choices = f.engagements();
            String[] last = parts.project.get("engagement").split(" ");
            Engagement e = null;
            if (last.length == 2 && last[0].equals(s.address().origin()) && choices.stream().anyMatch(c -> c.id().equals(last[1]))) e = f.engagement(last[1]);
            if (session != s) return;
            scope = e == null ? null : new ScopeCheck(e);
            logging = e != null && me.canWrite() && parts.project.get("log").equals(e.id());
            now(new State(Phase.IN, s.address().origin(), null, me, state.kept, state.keptForLater, choices, e, me.canWrite() ? "" : "This connection may only read. To send findings, disconnect and connect again, and choose “Read and submit”."));
            outbox.retry();
        } catch (Problem e) {
            if (session != s) return;
            if (e.kind() == Problem.Kind.SIGNED_OUT) ended(e);
            else now(state.with(Phase.IN, e.getMessage()));
        }
    }

    /** The server doesn't know the connection any more. */
    private void ended(Problem why) {
        leave(why.getMessage());
    }

    private void leave(String problem) {
        turnAwayFromLog();
        session = null;
        flawtrail = null;
        scope = null;
        now(new State(Phase.OUT, state.address, null, null, "", false, List.of(), null, problem));
    }

    /** Ends the connection here and at the server. */
    public void disconnect() {
        Session s = session;
        if (s == null) return;
        leave("");
        background.finish(() -> {
            try {
                s.disconnect();
            } catch (Problem e) {
                if (session == null) now(state.with(Phase.OUT, "Burp has forgotten its key, but Flawtrail didn't hear that. End it there too, under Your account and Connected apps."));
            }
        });
    }

    /** Every half minute: what waits, and what is due. */
    private void look() {
        Session s = session;
        if (s == null) return;
        if (state.me == null) {
            if (state.phase == Phase.IN) whoIsIt(s);
            return;
        }
        outbox.retry();
        if (!parts.clock.instant().isBefore(logSent.plus(ActivityLog.EVERY))) sendLog();
    }

    // The engagement

    /** Looks again which engagements there are. */
    public void reloadChoices() {
        Flawtrail f = flawtrail;
        if (f == null || state.me == null) return;
        background.run(() -> {
            try {
                List<Engagement.Short> choices = f.engagements();
                State s = state;
                if (flawtrail == f) now(new State(s.phase, s.address, s.page, s.me, s.kept, s.keptForLater, choices, s.engagement, ""));
            } catch (Problem e) {
                failed(f, e);
            }
        });
    }

    public void work(Engagement.Short in) {
        Flawtrail f = flawtrail;
        if (f == null) return;
        background.run(() -> {
            try {
                Engagement e = f.engagement(in.id());
                if (flawtrail != f) return;
                if (state.engagement == null || !state.engagement.id().equals(e.id())) turnAwayFromLog();
                parts.project.set("engagement", state.address + " " + e.id());
                scope = new ScopeCheck(e);
                now(state.with(e));
            } catch (Problem e) {
                failed(f, e);
            }
        });
    }

    /** Reads the engagement again, for its newest findings and scope. `then` runs after it, whether it worked or not. */
    public void refresh(Runnable then) {
        Flawtrail f = flawtrail;
        Engagement old = state.engagement;
        background.run(() -> {
            try {
                if (f != null && old != null) {
                    Engagement e = f.engagement(old.id());
                    if (flawtrail == f && state.engagement != null && state.engagement.id().equals(e.id())) {
                        scope = new ScopeCheck(e);
                        now(state.with(e));
                    }
                }
            } catch (Problem e) {
                failed(f, e);
            } finally {
                then.run();
            }
        });
    }

    /** The client to ask something with, on a thread of `later`. Null while nobody is connected. */
    public Flawtrail flawtrail() {
        return flawtrail;
    }

    private void failed(Flawtrail f, Problem e) {
        if (flawtrail != f) return;
        if (e.kind() == Problem.Kind.SIGNED_OUT) ended(e);
        else now(state.with(state.phase, e.getMessage()));
    }

    // The activity log

    public boolean isLogging() {
        return logging;
    }

    /** What went wrong with it. */
    public String logProblem() {
        return logProblem;
    }

    /** Whether the engagement says itself what is in scope. Otherwise Burp's target scope counts. */
    public boolean hasScope() {
        ScopeCheck now = scope;
        return now != null && now.saysSomething();
    }

    public void setLogging(boolean on) {
        Engagement e = state.engagement;
        logging = on && state.canSend();
        logProblem = "";
        parts.project.set("log", logging ? e.id() : "");
        if (logging) logSent = parts.clock.instant();
        changed();
    }

    /** A request of one of Burp's tools. On the thread it is sent with, so it is quick and keeps nothing of it. */
    public void saw(String tool, String method, String url) {
        ScopeCheck now = scope;
        Session s = session;
        if (!logging || now == null || s == null || s.address().covers(url)) return;
        if (now.saysSomething() ? now.covers(url) : parts.inBurpsScope.test(url)) log.saw(tool, method, url, parts.clock.instant());
    }

    /** What the next sending has in it. */
    public List<LogEntry> logPreview() {
        return log.preview();
    }

    public Instant nextLog() {
        return logSent.plus(ActivityLog.EVERY);
    }

    public void leaveOutOfLog(List<LogEntry> lines) {
        log.leaveOut(lines.stream().map(LogEntry::key).toList());
        changed();
    }

    public void sendLogNow() {
        background.run(() -> {
            Engagement e = state.engagement;
            Job.Owner owner = owner();
            if (e != null && owner != null) sendLines(new Logged(owner, e.id(), log));
        });
    }

    private void sendLog() {
        logSent = parts.clock.instant();
        for (Logged l : earlier) if (sendLines(l)) earlier.remove(l);
        Engagement e = state.engagement;
        Job.Owner owner = owner();
        if (logging && e != null && owner != null) sendLines(new Logged(owner, e.id(), log));
    }

    /** False: the lines are still here. */
    private boolean sendLines(Logged l) {
        Flawtrail f = flawtrail;
        if (f == null || !l.owner.equals(owner())) return false;
        List<LogEntry> lines = l.log.close();
        try {
            for (int i = 0; i < lines.size(); i += 200) {
                List<LogEntry> some = lines.subList(i, Math.min(lines.size(), i + 200));
                f.log(l.engagementId, some);
                l.log.sent(some);
            }
            logProblem = "";
            changed();
            return true;
        } catch (Problem e) {
            if (e.kind() == Problem.Kind.SIGNED_OUT) {
                ended(e);
                return false;
            }
            logProblem = e.getMessage();
            // It won't take them, now or later.
            if (e.kind() == Problem.Kind.NO && l.log == log) logging = false;
            changed();
            return e.kind() == Problem.Kind.NO;
        }
    }

    /** Lines that were counted for one engagement never go to another. */
    private void turnAwayFromLog() {
        Engagement e = state.engagement;
        Job.Owner owner = owner();
        ActivityLog old = log;
        if (logging && e != null && owner != null && !old.preview().isEmpty()) earlier.add(new Logged(owner, e.id(), old));
        log = new ActivityLog();
        logging = false;
        logProblem = "";
    }

    /** Burp unloads the extension, or closes. The last lines of the log and a Disconnect get two seconds. */
    @Override
    public void close() {
        stopConnecting();
        if (logging && !log.preview().isEmpty() || !earlier.isEmpty()) background.finish(this::sendLog);
        background.close();
        // Only for now: the project still remembers that it was on.
        logging = false;
        changed();
        listeners.clear();
    }
}
