package com.flawtrail.burp.signin;

import com.flawtrail.burp.api.Http;
import com.flawtrail.burp.api.Problem;
import com.flawtrail.burp.api.Replies;
import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Has a key that works, and gets the next one in time. Several Burps on one computer share a
 * connection through the password store, so before one renews it looks whether another did.
 */
public final class Session {
    private static final long SPARE_SECONDS = 60;
    private final Http http;
    private final Address address;
    private final KeyLock lock;
    private final Clock clock;
    /** One thread of ours at a time, before the lock between programs. */
    private final ReentrantLock turn = new ReentrantLock();
    private volatile KeyStore store;
    private volatile Keys keys;
    private volatile boolean ended;

    /** `store` has these keys already, or is a new Memory. */
    public Session(Http http, Address address, KeyStore store, KeyLock lock, Clock clock, Keys keys) {
        this.http = http;
        this.address = address;
        this.store = store;
        this.lock = lock;
        this.clock = clock;
        this.keys = keys;
    }

    public Address address() {
        return address;
    }

    /** Where the keys are kept now. */
    public String place() {
        return store.place();
    }

    public boolean isKept() {
        return !(store instanceof PasswordStores.Memory);
    }

    private boolean fresh(Keys k) {
        return k.until().isAfter(clock.instant().plusSeconds(SPARE_SECONDS));
    }

    /** A call with the key in its header. When the server doesn't know the key any more, once more with the next. */
    public Http.Answer send(Http.Call call) throws Problem {
        Keys now = current(null);
        Http.Answer a = Replies.send(http, with(call, now));
        return a.status() == 401 ? Replies.send(http, with(call, current(now))) : a;
    }

    private static Http.Call with(Http.Call call, Keys k) {
        Map<String, String> headers = new LinkedHashMap<>(call.headers());
        headers.put("Authorization", "Bearer " + k.access());
        return new Http.Call(call.method(), call.address(), headers, call.body());
    }

    /** `refused`: the server didn't take this one. */
    private Keys current(Keys refused) throws Problem {
        Keys now = keys;
        if (!ended && now != refused && fresh(now)) return now;
        turn.lock();
        try {
            if (ended) throw endedProblem();
            now = keys;
            if (now != refused && fresh(now)) return now;
            try (KeyLock.Held held = lock.take()) {
                Optional<Keys> kept = kept(now);
                if (kept.isEmpty()) throw end();
                if (!kept.get().refresh().equals(now.refresh())) {
                    // Another Burp was here first.
                    keys = now = kept.get();
                    if (fresh(now)) return now;
                }
                return keys = renew(now);
            }
        } finally {
            turn.unlock();
        }
    }

    /** What the store has. Empty: somebody disconnected in another Burp. */
    private Optional<Keys> kept(Keys mine) {
        try {
            return isKept() ? store.read(address) : Optional.of(mine);
        } catch (KeyStore.Unusable e) {
            return Optional.of(mine);
        }
    }

    private Keys renew(Keys old) throws Problem {
        SignIn.Places places = SignIn.placesOf(http, address);
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("grant_type", "refresh_token");
        fields.put("client_id", old.clientId());
        fields.put("refresh_token", old.refresh());
        fields.put("resource", address.resource());
        Http.Answer a = Replies.send(http, SignIn.post(places.token(), fields));
        String error = Replies.oauthError(a);
        if (error.equals("invalid_grant") || error.equals("invalid_client")) {
            forget();
            throw end();
        }
        Keys next = SignIn.keysFrom(a, old.clientId(), clock);
        try {
            store.save(address, next);
        } catch (KeyStore.Unusable e) {
            // The old one is spent, so what is in the store would only end the connection.
            forget();
            store = new PasswordStores.Memory();
        }
        return next;
    }

    private void forget() {
        try {
            store.delete(address);
        } catch (KeyStore.Unusable e) {
            // It is of no use to anybody any more.
        }
    }

    private Problem end() {
        ended = true;
        return endedProblem();
    }

    private static Problem endedProblem() {
        return new Problem(Problem.Kind.SIGNED_OUT, "The connection has ended. Press Connect to sign in again.");
    }

    /** Ends it at the server too, for every Burp that uses it. Throws when the server didn't hear it: the keys are gone from here all the same. */
    public void disconnect() throws Problem {
        turn.lock();
        try (KeyLock.Held held = lock.take()) {
            if (ended) return;
            Keys last = kept(keys).orElse(keys);
            ended = true;
            forget();
            revoke(http, address, last);
        } finally {
            turn.unlock();
        }
    }

    /** Ends a connection at the server. */
    public static void revoke(Http http, Address address, Keys keys) throws Problem {
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("token", keys.refresh());
        fields.put("client_id", keys.clientId());
        Http.Answer a = Replies.send(http, SignIn.post(SignIn.placesOf(http, address).revoke(), fields));
        if (a.status() / 100 != 2) throw Replies.problemIn(a);
    }
}
