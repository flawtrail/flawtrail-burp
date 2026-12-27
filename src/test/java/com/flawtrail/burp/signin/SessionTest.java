package com.flawtrail.burp.signin;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.flawtrail.burp.api.Http;
import com.flawtrail.burp.api.Problem;
import com.flawtrail.burp.fake.Clocks;
import com.flawtrail.burp.fake.FakeFlawtrail;
import com.flawtrail.burp.fake.JavaHttp;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

@Timeout(60)
class SessionTest {
    /** What two Burps on one computer share. */
    private static final class Shared implements KeyStore {
        final Map<Address, String> all = new ConcurrentHashMap<>();
        volatile boolean full;

        @Override
        public Optional<Keys> read(Address address) {
            return Optional.ofNullable(all.get(address)).map(Keys::read);
        }

        @Override
        public void save(Address address, Keys keys) throws Unusable {
            if (full) throw new Unusable("It is locked.");
            all.put(address, keys.write());
        }

        @Override
        public void delete(Address address) {
            all.remove(address);
        }

        @Override
        public String place() {
            return "shared";
        }
    }

    @TempDir
    Path folder;

    private final Clocks clock = new Clocks();
    private final Shared store = new Shared();
    private FakeFlawtrail server;
    private Address address;
    private Keys keys;

    @BeforeEach
    void start() throws Exception {
        server = new FakeFlawtrail();
        address = Address.read(server.origin());
        keys = new SignIn(new JavaHttp(), clock).run(address, server.browser());
        store.save(address, keys);
    }

    @AfterEach
    void stop() {
        server.close();
    }

    private Session burp() {
        return new Session(new JavaHttp(), address, store, new KeyLock(folder), clock, keys);
    }

    private int me(Session s) throws Problem {
        return s.send(new Http.Call("GET", address.at("/api/v1/me"), Map.of(), null)).status();
    }

    @Test
    void usesItsKeyAndGetsTheNextInTime() throws Exception {
        Session s = burp();
        assertEquals(200, me(s));
        assertEquals(0, server.renewed.get());
        clock.passes(Duration.ofSeconds(3541));
        assertEquals(200, me(s));
        assertEquals(200, me(s));
        assertEquals(1, server.renewed.get());
        assertFalse(store.read(address).orElseThrow().refresh().equals(keys.refresh()));
    }

    @Test
    void getsTheNextWhenTheServerRefusesThisOne() throws Exception {
        Session s = burp();
        server.expire();
        assertEquals(200, me(s));
        assertEquals(1, server.renewed.get());
    }

    @Test
    void twoBurpsDoNotThrowEachOtherOut() throws Exception {
        List<Session> all = List.of(burp(), burp(), burp());
        try (ExecutorService threads = Executors.newFixedThreadPool(12)) {
            for (int hour = 0; hour < 5; hour++) {
                clock.passes(Duration.ofHours(1));
                List<Future<Integer>> answers = new ArrayList<>();
                for (int i = 0; i < 12; i++) {
                    Session s = all.get(i % 3);
                    answers.add(threads.submit(() -> me(s)));
                }
                for (Future<Integer> a : answers) assertEquals(200, a.get());
            }
        }
        // One of the three asked, each hour.
        assertEquals(5, server.renewed.get());
    }

    @Test
    void endsWhenTheConnectionEnded() {
        server.end();
        Session s = burp();
        assertEquals(Problem.Kind.SIGNED_OUT, assertThrows(Problem.class, () -> me(s)).kind());
        assertTrue(store.all.isEmpty());
    }

    @Test
    void endsWhenAnotherBurpDisconnected() throws Exception {
        Session one = burp();
        Session two = burp();
        one.disconnect();
        assertEquals(List.of(keys.refresh()), server.revoked);
        assertTrue(store.all.isEmpty());
        assertEquals(Problem.Kind.SIGNED_OUT, assertThrows(Problem.class, () -> me(two)).kind());
        assertEquals(Problem.Kind.SIGNED_OUT, assertThrows(Problem.class, () -> me(one)).kind());
    }

    @Test
    void keepsTheKeyWhenNobodyAnswers() throws Exception {
        Session s = burp();
        clock.passes(Duration.ofHours(1));
        server.close();
        assertEquals(Problem.Kind.LATER, assertThrows(Problem.class, () -> me(s)).kind());
        assertEquals(keys, store.read(address).orElseThrow());
    }

    @Test
    void goesOnWithoutAStoreThatStopsWorking() throws Exception {
        Session s = burp();
        store.full = true;
        clock.passes(Duration.ofHours(1));
        assertEquals(200, me(s));
        assertFalse(s.isKept());
        assertTrue(store.all.isEmpty(), "the old key would end the connection");
        clock.passes(Duration.ofHours(1));
        assertEquals(200, me(s));
    }

    @Test
    void theLockHoldsBetweenPrograms() throws Exception {
        String java = ProcessHandle.current().info().command().orElseThrow();
        Process other = new ProcessBuilder(java, "-cp", System.getProperty("java.class.path"), Holder.class.getName(), folder.toString()).redirectError(ProcessBuilder.Redirect.INHERIT).start();
        try {
            assertEquals('h', other.getInputStream().read());
            long before = System.nanoTime();
            new KeyLock(folder).take().close();
            assertTrue(System.nanoTime() - before > 300_000_000L, "it didn't wait");
        } finally {
            other.destroyForcibly().waitFor();
        }
    }

    /** Another Burp, which has the lock for a second. */
    static final class Holder {
        public static void main(String[] args) throws Exception {
            KeyLock.Held held = new KeyLock(Path.of(args[0])).take();
            System.out.write('h');
            System.out.flush();
            Thread.sleep(1000);
            held.close();
        }
    }
}
