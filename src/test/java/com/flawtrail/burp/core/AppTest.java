package com.flawtrail.burp.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.flawtrail.burp.api.Engagement;
import com.flawtrail.burp.api.Json;
import com.flawtrail.burp.api.NewFinding;
import com.flawtrail.burp.api.Proof;
import com.flawtrail.burp.fake.Clocks;
import com.flawtrail.burp.fake.FakeFlawtrail;
import com.flawtrail.burp.fake.JavaHttp;
import com.flawtrail.burp.log.LogEntry;
import com.flawtrail.burp.signin.Address;
import com.flawtrail.burp.signin.KeyLock;
import com.flawtrail.burp.signin.PasswordStores;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.stream.IntStream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

/** The whole extension without Burp and without its window, against a server that behaves like Flawtrail. */
@Timeout(60)
class AppTest {
    private static final class Remembered implements Settings {
        final Map<String, String> all = new ConcurrentHashMap<>();

        @Override
        public String get(String name) {
            return all.getOrDefault(name, "");
        }

        @Override
        public void set(String name, String value) {
            all.put(name, value);
        }
    }

    @TempDir
    Path folder;

    private final Clocks clock = new Clocks();
    private final Remembered person = new Remembered();
    private final Remembered project = new Remembered();
    private final PasswordStores.Memory store = new PasswordStores.Memory();
    private final List<Throwable> unexpected = new CopyOnWriteArrayList<>();
    private FakeFlawtrail server;
    private App app;

    @BeforeEach
    void start() throws Exception {
        server = new FakeFlawtrail();
        app = burp();
    }

    @AfterEach
    void stop() {
        app.close();
        server.close();
        assertEquals(List.of(), unexpected);
    }

    private App burp() {
        return new App(new App.Parts(new JavaHttp(), store, new KeyLock(folder), person, project, server.browser(), url -> url.startsWith("https://in.burp.example"), clock, unexpected::add));
    }

    private static void until(BooleanSupplier what) {
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
        while (!what.getAsBoolean()) {
            if (System.nanoTime() > end) throw new AssertionError("It never happened.");
            try {
                Thread.sleep(5);
            } catch (InterruptedException e) {
                throw new AssertionError(e);
            }
        }
    }

    private void connect() {
        app.connect(server.origin() + "/login");
        until(() -> app.state().phase() == App.Phase.IN && app.state().me() != null);
    }

    private void connectAndChoose() {
        connect();
        app.work(app.state().choices().getFirst());
        until(() -> app.state().engagement() != null);
    }

    private static Proof piece(int n) {
        return new Proof("GET /" + n + ", answered 200", "GET /" + n + " HTTP/1.1", "HTTP/1.1 200 OK", "");
    }

    private static List<Proof> pieces(int n) {
        return IntStream.range(0, n).mapToObj(AppTest::piece).toList();
    }

    private static NewFinding finding(String title, String mark) {
        return new NewFinding(title, "high", "", "", List.of("GET https://portal.nordlys.example/1"), "What it is.", "", mark);
    }

    private Job newFinding(String title, int proof) {
        return Job.finding(app.owner(), "e-1", "PT-2026-014", finding(title, ""), pieces(proof));
    }

    private Job sent(Job job) throws Exception {
        CompletableFuture<Job> answer = new CompletableFuture<>();
        app.outbox().send(job, answer::complete);
        return answer.get(20, TimeUnit.SECONDS);
    }

    @Test
    void connectsAndRemembersWhereAndWhat() throws Exception {
        connectAndChoose();
        assertEquals("Kari Nordmann", app.state().me().name());
        assertTrue(app.state().me().inMyName());
        assertEquals(List.of("PT-2026-014"), app.state().choices().stream().map(Engagement.Short::code).toList(), "only what takes work");
        assertEquals(server.origin(), person.get("address"));

        // Burp opens again, with the same project.
        App later = burp();
        later.start();
        until(() -> later.state().engagement() != null);
        assertEquals("PT-2026-014", later.state().engagement().code());
        later.close();

        // And with another project: connected, but no engagement.
        project.all.clear();
        App other = burp();
        other.start();
        until(() -> other.state().phase() == App.Phase.IN);
        assertNull(other.state().engagement());
        other.close();
    }

    @Test
    void neverWritesAKeyInTheSettings() {
        connectAndChoose();
        assertFalse((person.all.toString() + project.all).contains("mc"));
    }

    @Test
    void saysWhatWentWrongAndCanTryAgain() {
        server.person = FakeFlawtrail.Person.REFUSES;
        app.connect(server.origin());
        until(() -> app.state().phase() == App.Phase.OUT && !app.state().problem().isEmpty());
        assertEquals("It wasn't allowed in the browser, so Burp isn't connected.", app.state().problem());
        server.person = FakeFlawtrail.Person.ALLOWS;
        connect();
        assertEquals("", app.state().problem());
    }

    @Test
    void stoppingIsNoProblem() {
        server.person = FakeFlawtrail.Person.NEVER_COMES;
        app.connect(server.origin());
        until(() -> app.state().page() != null);
        app.stopConnecting();
        until(() -> app.state().phase() == App.Phase.OUT);
        assertEquals("", app.state().problem());
    }

    @Test
    void connectingAgainEndsTheOldConnection() throws Exception {
        connect();
        String old = store.read(Address.read(server.origin())).orElseThrow().refresh();
        connect();
        until(() -> server.revoked.contains(old));
    }

    @Test
    void disconnectingEndsItAtTheServerToo() {
        connect();
        app.disconnect();
        until(() -> server.revoked.size() == 1);
        assertEquals(App.Phase.OUT, app.state().phase());
        assertNull(app.owner());
    }

    @Test
    void aConnectionThatOnlyReadsSendsNothing() {
        server.canWrite = false;
        connect();
        app.work(app.state().choices().getFirst());
        until(() -> app.state().engagement() != null);
        assertFalse(app.state().canSend());
        app.setLogging(true);
        assertFalse(app.isLogging());
    }

    @Test
    void sendsAFindingWithAllItsProof() throws Exception {
        connectAndChoose();
        Job job = sent(newFinding("SQL injection", 23));
        assertEquals(Job.State.SENT, job.state());
        assertEquals("F-0" + job.findingId().substring(2), job.ref());
        assertEquals(23, server.findings.get(job.findingId()).proof().size());
        assertEquals(List.of("https://portal.nordlys.example/1"), server.findings.get(job.findingId()).targets().stream().map(t -> t.substring(4)).toList());
        assertEquals(server.origin() + "/engagements/e-1/findings/" + job.findingId(), app.pageOf(job).orElseThrow().toString());
    }

    @Test
    void addsProofToOneThatIsThere() throws Exception {
        connectAndChoose();
        server.there("f-7", "Broken access control", "");
        Job job = sent(Job.proof(app.owner(), "e-1", "PT-2026-014", "f-7", "F-07", pieces(2), List.of("GET https://portal.nordlys.example/2")));
        assertEquals("Proof added: 2.", job.said());
        assertEquals(2, server.findings.get("f-7").proof().size());
        Json body = server.seen.stream().filter(s -> s.path().endsWith("/evidence")).findFirst().orElseThrow().json();
        assertEquals("http", body.get("evidence").list().getFirst().get("kind").text());
        assertEquals("GET https://portal.nordlys.example/2", body.get("affected").texts().getFirst());
    }

    @Test
    void keepsWhatCouldNotBeSentAndSendsItOnce() throws Exception {
        connectAndChoose();
        server.breaks = 503;
        Job job = sent(newFinding("SQL injection", 1));
        assertEquals(Job.State.WAITING, job.state());
        assertEquals(1, app.outbox().waiting());
        server.breaks = 0;
        app.outbox().retry();
        assertEquals(Job.State.SENT, job.state());
        assertEquals(1, server.findings.size());
    }

    @Test
    void aLostAnswerMakesNoSecondFinding() throws Exception {
        connectAndChoose();
        server.losesAnswers.set(1);
        Job job = sent(newFinding("SQL injection", 3));
        assertEquals(Job.State.WAITING, job.state());
        assertEquals(1, server.findings.size());
        app.outbox().retry();
        assertEquals(Job.State.SENT, job.state());
        assertEquals(1, server.findings.size());
        assertEquals(3, server.findings.get(job.findingId()).proof().size());
    }

    @Test
    void aLostAnswerMakesNoSecondProof() throws Exception {
        connectAndChoose();
        FakeFlawtrail.Finding f = server.there("f-7", "Broken access control", "");
        // A colleague wrote the same caption before.
        f.proof().add(Map.of("id", "p-0", "caption", "GET /0, answered 200"));
        server.losesAnswers.set(1);
        Job job = sent(Job.proof(app.owner(), "e-1", "PT-2026-014", "f-7", "F-07", pieces(15), List.of()));
        assertEquals(Job.State.WAITING, job.state());
        app.outbox().retry();
        assertEquals(Job.State.SENT, job.state());
        assertEquals(16, f.proof().size());
    }

    @Test
    void newPlacesOfAKnownIssueArriveOnceToo() throws Exception {
        connectAndChoose();
        FakeFlawtrail.Finding f = server.there("f-7", "SQL injection", "mark", "https://portal.nordlys.example/0");
        // It didn't arrive the first time: known by its mark, but without the new place.
        server.breaks = 502;
        Job job = Job.finding(app.owner(), "e-1", "PT-2026-014", finding("SQL injection", "mark"), pieces(1));
        sent(job);
        server.breaks = 0;
        app.outbox().retry();
        assertEquals(Job.State.SENT, job.state());
        assertEquals(1, f.proof().size());
        assertEquals(2, f.targets().size());
        assertTrue(job.wasThere());
        assertEquals("Added to F-07.", job.said());
    }

    @Test
    void saysWhyItWasRefused() throws Exception {
        connectAndChoose();
        Job job = sent(newFinding("Not this one", 1));
        assertEquals(Job.State.REFUSED, job.state());
        assertEquals("The title is taken.", job.said());
        app.outbox().remove(job);
        assertTrue(app.outbox().jobs().isEmpty());
    }

    @Test
    void waitsWhenTheConnectionEnded() throws Exception {
        connectAndChoose();
        server.end();
        Job job = sent(newFinding("SQL injection", 1));
        assertEquals(Job.State.WAITING, job.state());
        assertEquals(App.Phase.OUT, app.state().phase());
        assertEquals("The connection has ended. Press Connect to sign in again.", app.state().problem());
        // Connected again, it goes out without being asked.
        connect();
        until(() -> job.state() == Job.State.SENT);
    }

    @Test
    void sendsNothingToAnotherFlawtrail() throws Exception {
        connectAndChoose();
        server.breaks = 503;
        Job job = sent(newFinding("SQL injection", 1));
        try (FakeFlawtrail other = new FakeFlawtrail()) {
            App.Parts parts = new App.Parts(new JavaHttp(), store, new KeyLock(folder), person, project, other.browser(), u -> false, clock, unexpected::add);
            app.disconnect();
            until(() -> app.state().phase() == App.Phase.OUT);
            // The browser belongs to the App, so the job is tried from one that is connected elsewhere.
            App elsewhere = new App(parts);
            elsewhere.connect(other.origin());
            until(() -> elsewhere.state().phase() == App.Phase.IN);
            elsewhere.outbox().send(job, j -> {});
            until(() -> job.said().contains("another connection"));
            assertEquals(Job.State.WAITING, job.state());
            assertTrue(other.findings.isEmpty());
            elsewhere.close();
        }
    }

    @Test
    void theLogIsOffUntilSomebodyTurnsItOn() {
        connectAndChoose();
        app.saw("Burp Repeater", "GET", "https://portal.nordlys.example/");
        assertTrue(app.logPreview().isEmpty());
        app.setLogging(true);
        app.saw("Burp Repeater", "GET", "https://portal.nordlys.example/a?b=secret");
        app.saw("Burp Repeater", "GET", "https://pay.nordlys.example/");
        app.saw("Burp Repeater", "GET", "https://other.example/");
        app.saw("Burp Extensions", "GET", server.origin() + "/api/v1/me");
        assertEquals(1, app.logPreview().size());
        app.sendLogNow();
        until(() -> server.log.size() == 1);
        until(() -> app.logPreview().isEmpty());
        Json line = server.log.getFirst();
        assertEquals("https://portal.nordlys.example", line.get("target").text());
        assertEquals("1 request:\nGET /a", line.get("description").text());
        assertEquals("2026-12-27T09:00:00Z", line.get("startedAt").text());
        assertFalse(server.seen.toString().contains("secret"));
    }

    @Test
    void theLogUsesBurpsScopeWhenTheEngagementHasNone() {
        server.scopeIn = "[{\"kind\":\"mobile_app\",\"value\":\"Nordlys for iOS\"}]";
        connectAndChoose();
        app.setLogging(true);
        assertFalse(app.hasScope());
        app.saw("Burp Proxy", "GET", "https://in.burp.example/");
        app.saw("Burp Proxy", "GET", "https://portal.nordlys.example/");
        assertEquals(List.of("https://in.burp.example"), app.logPreview().stream().map(LogEntry::target).toList());
    }

    @Test
    void theLogKeepsLinesWhileNobodyAnswersAndSendsThemWhenBurpCloses() {
        connectAndChoose();
        app.setLogging(true);
        app.saw("Burp Repeater", "GET", "https://portal.nordlys.example/a");
        server.breaks = 503;
        app.sendLogNow();
        until(() -> !app.logProblem().isEmpty());
        assertEquals(1, app.logPreview().size());
        server.breaks = 0;
        app.saw("Burp Repeater", "GET", "https://portal.nordlys.example/b");
        app.close();
        assertEquals(2, server.log.size());
    }

    @Test
    void theServerHearsOfADisconnectEvenWhenBurpClosesRightAfter() {
        connect();
        app.disconnect();
        app.close();
        assertEquals(1, server.revoked.size());
    }

    @Test
    void theLogIsRememberedForThisEngagementOnly() {
        connectAndChoose();
        app.setLogging(true);
        App later = burp();
        later.start();
        until(() -> later.state().engagement() != null);
        assertTrue(later.isLogging());
        later.close();
        project.set("log", "e-other");
        App other = burp();
        other.start();
        until(() -> other.state().engagement() != null);
        assertFalse(other.isLogging());
        other.close();
    }

    @Test
    void warnsOfWhatIsOutOfScope() {
        connectAndChoose();
        assertEquals(Optional.of("pay.nordlys.example is out of scope in PT-2026-014. Belongs to Kelpie Pay"), app.scopeWarning("https://pay.nordlys.example/x"));
        assertEquals(Optional.empty(), app.scopeWarning("https://portal.nordlys.example/x"));
    }
}
