package com.flawtrail.burp.signin;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.flawtrail.burp.api.Http;
import com.flawtrail.burp.api.Problem;
import com.flawtrail.burp.fake.Clocks;
import com.flawtrail.burp.fake.FakeFlawtrail;
import com.flawtrail.burp.fake.JavaHttp;
import java.io.IOException;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.Socket;
import java.net.URI;
import java.time.Duration;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

@Timeout(30)
class SignInTest {
    private final Clocks clock = new Clocks();
    private FakeFlawtrail server;
    private Address address;

    @BeforeEach
    void start() throws Exception {
        server = new FakeFlawtrail();
        address = Address.read(server.origin());
    }

    @AfterEach
    void stop() {
        server.close();
    }

    private Keys signIn() throws Problem {
        return new SignIn(new JavaHttp(), clock).run(address, server.browser());
    }

    @Test
    void bringsBackAKeyForAnHour() throws Exception {
        Keys k = signIn();
        assertTrue(k.access().startsWith("mca_"));
        assertTrue(k.refresh().startsWith("mcr_"));
        assertEquals(clock.instant().plusSeconds(3600), k.until());
        assertFalse(k.toString().contains("mc"), "a key in a log");
    }

    @Test
    void takesNoAnswerWithAnotherState() throws Exception {
        server.person = FakeFlawtrail.Person.SENDS_ANOTHER_STATE_FIRST;
        assertTrue(signIn().access().startsWith("mca_"));
        assertFalse(server.seen.stream().anyMatch(s -> s.body().contains("stolen")));
    }

    @Test
    void takesNoAnswerOfAnotherServer() {
        server.person = FakeFlawtrail.Person.COMES_FROM_ANOTHER_SERVER;
        assertTrue(assertThrows(Problem.class, this::signIn).getMessage().contains("another server"));
        assertFalse(server.seen.stream().anyMatch(s -> s.path().equals("/api/oauth/token")));
    }

    @Test
    void saysWhenItWasNotAllowed() {
        server.person = FakeFlawtrail.Person.REFUSES;
        assertEquals("It wasn't allowed in the browser, so Burp isn't connected.", assertThrows(Problem.class, this::signIn).getMessage());
    }

    @Test
    void canBeStopped() throws Exception {
        server.person = FakeFlawtrail.Person.NEVER_COMES;
        SignIn s = new SignIn(new JavaHttp(), clock);
        URI[] page = new URI[1];
        Problem p = assertTimeoutPreemptively(Duration.ofSeconds(10), () -> assertThrows(Problem.class, () -> s.run(address, u -> {
            page[0] = u;
            s.stop();
        })));
        assertEquals("You stopped connecting.", p.getMessage());
        // And nobody listens any more.
        URI back = URI.create(FakeFlawtrail.form(page[0].getRawQuery()).get("redirect_uri"));
        assertThrows(ConnectException.class, () -> new Socket(back.getHost(), back.getPort()).close());
    }

    @Test
    void waitsNoLongerThanItSays() throws Exception {
        try (Loopback l = new Loopback("s")) {
            assertNull(l.await(Duration.ofMillis(50)));
            assertThrows(IOException.class, () -> new Socket(InetAddress.getByName("127.0.0.1"), URI.create(l.address()).getPort()).close());
        }
    }

    @Test
    void anIdleConnectionDoesNotHoldUpTheBrowser() throws Exception {
        try (Loopback l = new Loopback("s"); Socket idle = new Socket("127.0.0.1", URI.create(l.address()).getPort())) {
            assertTrue(idle.isConnected());
            new Thread(() -> {
                try {
                    URI.create(l.address() + "?state=s&code=a%2Bb").toURL().openStream().readAllBytes();
                } catch (IOException e) {
                    throw new IllegalStateException(e);
                }
            }).start();
            assertEquals("a+b", l.await(Duration.ofSeconds(5)).get("code"));
        }
    }

    /** One answer for everything. */
    private static Http always(int status, String body, Map<String, String> headers) {
        return call -> new Http.Answer(status, headers, body);
    }

    private String refused(Http http) {
        return assertThrows(Problem.class, () -> SignIn.placesOf(http, address)).getMessage();
    }

    @Test
    void saysWhatIsWrongWithAnAddress() {
        assertTrue(refused(always(200, "<html>", Map.of())).contains("There is no Flawtrail at"));
        assertTrue(refused(always(404, "{\"statusMessage\":\"Not found\"}", Map.of())).contains("There is no Flawtrail at"));
        assertTrue(refused(always(404, "{\"statusMessage\":\"Set NUXT_PUBLIC_ORIGIN first.\"}", Map.of())).contains("Set NUXT_PUBLIC_ORIGIN"));
        assertTrue(refused(always(301, "", Map.of("location", "https://www.a.example/x?secret=1"))).contains("on to another address: https://www.a.example. Use"));
        assertTrue(refused(always(200, "{\"resource\":\"https://b.example/api/v1\"}", Map.of())).contains("its address is https://b.example"));
        assertTrue(refused(call -> {
            throw new Http.NoAnswer("Nobody there.");
        }).contains("Nobody there."));
    }

    @Test
    void givesNoKeyToAnotherServer() {
        // The server is right about itself, and then names a place elsewhere.
        String o = address.origin();
        Http http = call -> new Http.Answer(200, Map.of(), call.address().getPath().contains("protected")
            ? "{\"resource\":\"" + o + "/api/v1\",\"authorization_servers\":[\"" + o + "\"]}"
            : "{\"issuer\":\"" + o + "\",\"code_challenge_methods_supported\":[\"S256\"],\"authorization_endpoint\":\"" + o + "/a\",\"token_endpoint\":\"https://evil.example/t\",\"registration_endpoint\":\"" + o + "/r\",\"revocation_endpoint\":\"" + o + "/x\"}");
        assertTrue(refused(http).contains("doesn't sign people in the way"));
    }

    @Test
    void theSecretsOfPkceFit() {
        // From RFC 7636, appendix B.
        assertEquals("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", Pkce.sha256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"));
        assertTrue(Pkce.random().matches("[\\w-]{43}"));
    }
}
