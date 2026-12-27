package com.flawtrail.burp.signin;

import com.flawtrail.burp.api.Http;
import com.flawtrail.burp.api.Json;
import com.flawtrail.burp.api.Problem;
import com.flawtrail.burp.api.Replies;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.stream.Collectors;

/**
 * Signing in with the browser: OAuth with an authorization code, PKCE and an address on this
 * computer that the browser comes back to. Burp never sees a password.
 */
public final class SignIn {
    /** How the page with Allow calls us, and the history of what we send. */
    static final String CALLED = "Burp Suite";

    private static final Duration PATIENCE = Duration.ofMinutes(5);
    private final Http http;
    private final Clock clock;
    private volatile Loopback waiting;
    private volatile boolean stopped;

    public SignIn(Http http, Clock clock) {
        this.http = http;
        this.clock = clock;
    }

    /** Where a server signs people in. */
    record Places(URI authorize, URI token, URI register, URI revoke) {}

    /** `open` gets the page to show in the browser. Takes as long as the person does, up to five minutes. */
    public Keys run(Address address, Consumer<URI> open) throws Problem {
        Places places = placesOf(http, address);
        String state = Pkce.random();
        String verifier = Pkce.random();
        try (Loopback back = new Loopback(state)) {
            waiting = back;
            if (stopped) throw stoppedProblem();
            String client = register(places, back.address());
            Map<String, String> asked = new LinkedHashMap<>();
            asked.put("response_type", "code");
            asked.put("client_id", client);
            asked.put("redirect_uri", back.address());
            asked.put("code_challenge", Pkce.sha256(verifier));
            asked.put("code_challenge_method", "S256");
            asked.put("state", state);
            asked.put("scope", "read submit direct");
            asked.put("resource", address.resource());
            open.accept(URI.create(places.authorize + "?" + form(asked)));

            Map<String, String> answer = back.await(PATIENCE);
            if (stopped) throw stoppedProblem();
            if (answer == null) throw Problem.no("Nobody pressed Allow within five minutes. Press Connect to try again.");
            // Another server could send its own answer here. This one says who it is.
            if (!address.origin().equals(answer.get("iss"))) throw Problem.no("The answer came from another server than " + address + ". Press Connect to try again.");
            if (!answer.containsKey("code")) throw refused(answer);
            Map<String, String> trade = new LinkedHashMap<>();
            trade.put("grant_type", "authorization_code");
            trade.put("client_id", client);
            trade.put("code", answer.get("code"));
            trade.put("code_verifier", verifier);
            trade.put("redirect_uri", back.address());
            trade.put("resource", address.resource());
            return keysFrom(Replies.send(http, post(places.token, trade)), client, clock);
        } catch (IOException e) {
            throw Problem.no("Burp can't wait for the browser on this computer: no port could be opened. A firewall or security program may stop it.");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw stoppedProblem();
        } finally {
            waiting = null;
        }
    }

    /** They changed their mind, or Burp closes. */
    public void stop() {
        stopped = true;
        Loopback now = waiting;
        if (now != null) now.close();
    }

    public boolean isStopped() {
        return stopped;
    }

    private static Problem stoppedProblem() {
        return Problem.no("You stopped connecting.");
    }

    private static Problem refused(Map<String, String> answer) {
        if ("access_denied".equals(answer.get("error"))) return Problem.no("It wasn't allowed in the browser, so Burp isn't connected.");
        String why = Replies.plain(answer.getOrDefault("error_description", ""));
        return Problem.no(why.isEmpty() ? "Flawtrail didn't let Burp in. Press Connect to try again." : why);
    }

    /** Asks the server where to sign in. Everything has to be at the address the person gave. */
    static Places placesOf(Http http, Address address) throws Problem {
        Json resource = document(http, address, "/.well-known/oauth-protected-resource/api/v1");
        String origin = resource.get("resource").text().replaceFirst("/api/v1$", "");
        if (!address.origin().equals(origin)) {
            throw Problem.no("This Flawtrail says that its address is " + Replies.plain(origin) + ". Use that one, or ask whoever runs it to correct NUXT_PUBLIC_ORIGIN.");
        }
        if (!resource.get("authorization_servers").texts().contains(origin)) throw strange(address);
        Json server = document(http, address, "/.well-known/oauth-authorization-server");
        if (!server.get("issuer").text().equals(origin) || !server.get("code_challenge_methods_supported").texts().contains("S256")) throw strange(address);
        return new Places(place(server, "authorization_endpoint", address), place(server, "token_endpoint", address), place(server, "registration_endpoint", address), place(server, "revocation_endpoint", address));
    }

    private static Json document(Http http, Address address, String path) throws Problem {
        Http.Answer a = Replies.send(http, new Http.Call("GET", address.at(path), Map.of("Accept", "application/json"), null));
        if (a.status() / 100 == 3) throw Problem.no(address + " sends you on to another address" + Replies.whereTo(a) + ". Use that one.");
        if (a.status() >= 500) throw Replies.problemIn(a);
        try {
            Json json = Json.parse(a.body());
            if (a.status() == 200 && json.isObject()) return json;
            // Flawtrail answers so when signing in from apps isn't set up.
            String why = Replies.plain(json.get("statusMessage").text());
            if (why.contains("NUXT_PUBLIC_ORIGIN")) throw Problem.no(why);
        } catch (Json.BadJson e) {
            // Some other page.
        }
        throw Problem.no("There is no Flawtrail at " + address + " that Burp can connect to. Check the address. Flawtrail 0.1.0-beta.11 and older can't do this yet.");
    }

    private static URI place(Json server, String name, Address address) throws Problem {
        String at = server.get(name).text();
        if (!address.covers(at)) throw strange(address);
        try {
            return URI.create(at);
        } catch (IllegalArgumentException e) {
            throw strange(address);
        }
    }

    private static Problem strange(Address address) {
        return Problem.no(address + " doesn't sign people in the way Flawtrail does. Check the address.");
    }

    private String register(Places places, String back) throws Problem {
        Map<String, Object> us = new LinkedHashMap<>();
        us.put("client_name", CALLED);
        us.put("redirect_uris", List.of(back));
        us.put("grant_types", List.of("authorization_code", "refresh_token"));
        us.put("response_types", List.of("code"));
        us.put("token_endpoint_auth_method", "none");
        Json made = Replies.json(Replies.send(http, new Http.Call("POST", places.register, Map.of("Content-Type", "application/json", "Accept", "application/json"), Json.write(us))));
        String id = made.get("client_id").text();
        if (id.isEmpty()) throw Problem.no("Flawtrail didn't give Burp a name to sign in with. Press Connect to try again.");
        return id;
    }

    static Http.Call post(URI to, Map<String, String> fields) {
        return new Http.Call("POST", to, Map.of("Content-Type", "application/x-www-form-urlencoded", "Accept", "application/json"), form(fields));
    }

    static Keys keysFrom(Http.Answer a, String client, Clock clock) throws Problem {
        Json t = Replies.json(a);
        String access = t.get("access_token").text();
        String refresh = t.get("refresh_token").text();
        // They go in a header, so nothing that could end it.
        if (!access.matches("[\\w.~+/=-]{1,4000}") || !refresh.matches("[\\w.~+/=-]{1,4000}")) throw Problem.no("Flawtrail's answer had no key in it. Press Connect to try again.");
        return new Keys(client, access, refresh, clock.instant().plusSeconds(Math.max(0, t.get("expires_in").number(3600))));
    }

    private static String form(Map<String, String> fields) {
        return fields.entrySet().stream().map(e -> e.getKey() + "=" + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8)).collect(Collectors.joining("&"));
    }
}
