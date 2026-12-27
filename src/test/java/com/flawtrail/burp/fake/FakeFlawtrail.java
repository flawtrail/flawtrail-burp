package com.flawtrail.burp.fake;

import com.flawtrail.burp.api.Json;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

/**
 * As much of Flawtrail as the extension talks to, with its rules: a code works once and with
 * its verifier, a key to renew with works once, and using it twice ends the connection.
 */
public final class FakeFlawtrail implements AutoCloseable {
    /** What the person does on the page with Allow. */
    public enum Person {
        ALLOWS,
        REFUSES,
        SENDS_ANOTHER_STATE_FIRST,
        COMES_FROM_ANOTHER_SERVER,
        NEVER_COMES,
    }

    public record Seen(String method, String path, String key, String body) {
        public Json json() {
            try {
                return Json.parse(body);
            } catch (Json.BadJson e) {
                throw new IllegalStateException(body, e);
            }
        }
    }

    public record Finding(String id, String title, String fingerprint, List<String> targets, List<Map<String, Object>> proof, boolean direct) {}

    public final List<Seen> seen = new CopyOnWriteArrayList<>();
    public final Map<String, Finding> findings = new ConcurrentHashMap<>();
    public final List<Json> log = new CopyOnWriteArrayList<>();
    public final List<String> revoked = new CopyOnWriteArrayList<>();
    public final AtomicInteger renewed = new AtomicInteger();
    public volatile Person person = Person.ALLOWS;
    /** What it calls itself when somebody comes back from the page with Allow. "": its address. */
    public volatile String called = "";
    public volatile boolean inMyName = true;
    public volatile boolean canWrite = true;
    /** Answers this instead, for calls that go to /api/v1. 0: as usual. */
    public volatile int breaks;
    /** Does what it is asked, and then closes the connection without an answer. So many times. */
    public final AtomicInteger losesAnswers = new AtomicInteger();
    public volatile String scopeIn = "[{\"kind\":\"url\",\"value\":\"https://portal.nordlys.example\",\"notes\":\"\"}]";
    public volatile String scopeOut = "[{\"kind\":\"domain\",\"value\":\"pay.nordlys.example\",\"notes\":\"Belongs to Kelpie Pay\"}]";

    private final HttpServer server;
    private final Map<String, Map<String, String>> codes = new ConcurrentHashMap<>();
    private final List<String> accessKeys = new CopyOnWriteArrayList<>();
    private final List<String> spent = new CopyOnWriteArrayList<>();
    private volatile String refreshKey = "";
    private final AtomicInteger count = new AtomicInteger();

    public FakeFlawtrail() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getByAddress(new byte[] {127, 0, 0, 1}), 0), 0);
        server.setExecutor(Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r);
            t.setDaemon(true);
            return t;
        }));
        server.createContext("/", this::handle);
        server.start();
    }

    public String origin() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @Override
    public void close() {
        server.stop(0);
    }

    /** The key of the last hour doesn't work any more. */
    public void expire() {
        accessKeys.clear();
    }

    /** Somebody ended the connection in Flawtrail. */
    public void end() {
        accessKeys.clear();
        spent.add(refreshKey);
        refreshKey = "";
    }

    public Finding there(String id, String title, String fingerprint, String... targets) {
        Finding f = new Finding(id, title, fingerprint, new CopyOnWriteArrayList<>(targets), new CopyOnWriteArrayList<>(), true);
        findings.put(id, f);
        return f;
    }

    /** Opens the page with Allow, as the browser would. */
    public Consumer<URI> browser() {
        return page -> {
            Thread t = new Thread(() -> visit(page));
            t.setDaemon(true);
            t.start();
        };
    }

    private void visit(URI page) {
        Map<String, String> q = form(page.getRawQuery());
        String back = q.get("redirect_uri");
        if (!back.matches("http://127\\.0\\.0\\.1:\\d+/callback") || !q.get("resource").equals(origin() + "/api/v1") || !q.get("code_challenge_method").equals("S256")) throw new IllegalStateException("Asked wrongly: " + q);
        String code = "code-" + count.incrementAndGet();
        codes.put(code, q);
        String iss = "&iss=" + encode(called.isEmpty() ? origin() : called);
        String state = "&state=" + encode(q.get("state"));
        switch (person) {
            case ALLOWS -> open(back + "?code=" + code + state + iss);
            case REFUSES -> open(back + "?error=access_denied" + state + iss);
            case SENDS_ANOTHER_STATE_FIRST -> {
                open(back + "?code=stolen&state=other" + iss);
                open(back.replace("/callback", "/favicon.ico"));
                open(back + "?code=" + code + state + iss);
            }
            case COMES_FROM_ANOTHER_SERVER -> open(back + "?code=" + code + state + "&iss=" + encode("https://other.example"));
            case NEVER_COMES -> {}
        }
    }

    private static void open(String address) {
        try {
            HttpURLConnection c = (HttpURLConnection) URI.create(address).toURL().openConnection();
            c.getResponseCode();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private void handle(HttpExchange x) throws IOException {
        String path = x.getRequestURI().getPath();
        String body = new String(x.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        String auth = x.getRequestHeaders().getFirst("Authorization");
        String key = auth == null ? "" : auth.replaceFirst("^Bearer ", "");
        seen.add(new Seen(x.getRequestMethod(), path, key, body));
        try {
            Object[] answer = path.startsWith("/api/v1") ? api(x.getRequestMethod(), path.substring(7), key, body) : door(path, body);
            if (path.startsWith("/api/v1") && x.getRequestMethod().equals("POST") && losesAnswers.getAndUpdate(n -> Math.max(0, n - 1)) > 0) {
                x.close();
                return;
            }
            byte[] out = (answer[1] instanceof String s ? s : Json.write(answer[1])).getBytes(StandardCharsets.UTF_8);
            x.getResponseHeaders().set("Content-Type", "application/json");
            x.sendResponseHeaders((int) answer[0], out.length);
            x.getResponseBody().write(out);
            x.close();
        } catch (RuntimeException e) {
            e.printStackTrace();
            x.sendResponseHeaders(500, -1);
        }
    }

    private static Object[] a(int status, Object body) {
        return new Object[] {status, body};
    }

    private static Object[] no(int status, String why) {
        return a(status, Map.of("statusCode", status, "statusMessage", why));
    }

    private Object[] door(String path, String body) {
        String o = origin();
        return switch (path) {
            case "/.well-known/oauth-protected-resource/api/v1" -> a(200, Map.of("resource", o + "/api/v1", "authorization_servers", List.of(o)));
            case "/.well-known/oauth-authorization-server" -> a(200, Map.of("issuer", o, "authorization_endpoint", o + "/oauth/authorize", "token_endpoint", o + "/api/oauth/token", "registration_endpoint", o + "/api/oauth/register", "revocation_endpoint", o + "/api/oauth/revoke", "code_challenge_methods_supported", List.of("S256")));
            case "/api/oauth/register" -> a(201, Map.of("client_id", "client-1"));
            case "/api/oauth/token" -> token(form(body));
            case "/api/oauth/revoke" -> {
                revoked.add(form(body).get("token"));
                if (form(body).get("token").equals(refreshKey)) end();
                yield a(200, Map.of());
            }
            default -> a(404, "<!doctype html><p>Not here");
        };
    }

    private synchronized Object[] token(Map<String, String> f) {
        if ("authorization_code".equals(f.get("grant_type"))) {
            Map<String, String> asked = codes.remove(f.getOrDefault("code", ""));
            if (asked == null || !asked.get("code_challenge").equals(sha256(f.get("code_verifier"))) || !asked.get("redirect_uri").equals(f.get("redirect_uri"))) return a(400, Map.of("error", "invalid_grant"));
            return keys();
        }
        String refresh = f.getOrDefault("refresh_token", "");
        if (spent.contains(refresh)) end();
        if (refresh.isEmpty() || !refresh.equals(refreshKey)) return a(400, Map.of("error", "invalid_grant", "error_description", "This connection has ended."));
        spent.add(refresh);
        renewed.incrementAndGet();
        return keys();
    }

    private Object[] keys() {
        int n = count.incrementAndGet();
        accessKeys.add("mca_" + n);
        refreshKey = "mcr_" + n;
        return a(200, Map.of("access_token", "mca_" + n, "refresh_token", refreshKey, "token_type", "Bearer", "expires_in", 3600, "scope", "read submit direct"));
    }

    private Object[] api(String method, String path, String key, String body) {
        if (breaks != 0) return no(breaks, "It is broken.");
        if (!accessKeys.contains(key)) return no(401, "Sign in.");
        String call = method + " " + path.replaceAll("/f-[\\w-]+", "/F").replace("/e-1", "/E");
        return switch (call) {
            case "GET /me" -> a(200, Map.of("id", "agent", "name", "Burp Suite", "token", Map.of("scope", canWrite ? "write" : "read"), "connection", Map.of("person", Map.of("id", "p-1", "name", "Kari Nordmann"), "direct", inMyName)));
            case "GET /engagements" -> a(200, List.of(Map.of("id", "e-1", "code", "PT-2026-014", "title", "Nordlys portal", "acceptsSubmissions", true), Map.of("id", "e-2", "code", "PT-2026-003", "title", "Done", "acceptsSubmissions", false)));
            case "GET /engagements/E" -> a(200, "{\"id\":\"e-1\",\"code\":\"PT-2026-014\",\"title\":\"Nordlys portal\",\"acceptsSubmissions\":true,\"scope\":{\"in\":" + scopeIn + ",\"out\":" + scopeOut + "},\"systems\":[{\"key\":\"S1\",\"name\":\"Portal\",\"url\":\"https://portal.nordlys.example\"}],\"findings\":" + Json.write(findings.values().stream().map(this::shortly).toList()) + "}");
            case "POST /engagements/E/findings" -> submit(json(body));
            case "GET /findings/F" -> finding(path.substring(10));
            case "POST /findings/F/evidence" -> proof(path.substring(10).replace("/evidence", ""), json(body));
            case "POST /engagements/E/log" -> {
                json(body).get("entries").list().stream().filter(e -> log.stream().noneMatch(l -> l.get("key").text().equals(e.get("key").text()))).forEach(log::add);
                yield a(201, Map.of("added", 1));
            }
            default -> no(404, "Not here: " + call);
        };
    }

    private Map<String, Object> shortly(Finding f) {
        Map<String, Object> m = new LinkedHashMap<>(Map.of("id", f.id, "title", f.title, "severity", "high", "state", f.direct ? "draft" : "triage", "fingerprint", f.fingerprint));
        m.put("ref", ref(f));
        return m;
    }

    private static String ref(Finding f) {
        return f.direct ? "F-0" + f.id.replaceAll("\\D", "") : null;
    }

    private synchronized Object[] submit(Json f) {
        if (f.get("title").text().equals("Not this one")) return no(400, "The title is taken.");
        String mark = f.get("fingerprint").text();
        Finding known = findings.values().stream().filter(k -> !mark.isEmpty() && k.fingerprint.equals(mark)).findFirst().orElse(null);
        if (known != null) {
            f.get("affected").texts().stream().filter(t -> !known.targets.contains(t)).forEach(known.targets::add);
            keep(known, f.get("evidence"));
            return a(200, answer(known, true));
        }
        Finding made = new Finding("f-" + count.incrementAndGet(), f.get("title").text(), mark, new CopyOnWriteArrayList<>(f.get("affected").texts()), new CopyOnWriteArrayList<>(), inMyName);
        findings.put(made.id, made);
        keep(made, f.get("evidence"));
        return a(201, answer(made, false));
    }

    private static Map<String, Object> answer(Finding f, boolean merged) {
        Map<String, Object> m = new LinkedHashMap<>(Map.of("findingId", f.id, "merged", merged, "message", f.direct ? "Saved as your draft " + ref(f) + "." : "It waits in triage."));
        m.put("ref", ref(f));
        return m;
    }

    private void keep(Finding f, Json evidence) {
        evidence.list().forEach(e -> f.proof.add(Map.of("id", "p-" + count.incrementAndGet(), "caption", e.get("caption").text(), "request", e.get("request").text(), "response", e.get("response").text(), "body", e.get("body").text(), "kind", e.get("kind").text())));
    }

    private Object[] finding(String id) {
        Finding f = findings.get(id);
        return f == null ? no(404, "This finding isn't there.") : a(200, Map.of("id", f.id, "affected", f.targets, "evidence", new ArrayList<>(f.proof)));
    }

    private Object[] proof(String id, Json body) {
        Finding f = findings.get(id);
        if (f == null) return no(404, "This finding isn't there.");
        int more = body.get("evidence").list().size();
        if (more < 1 || more > 10) return no(400, "Between 1 and 10.");
        if (f.proof.size() + more > 50) return no(409, "A finding holds 50 pieces of proof.");
        keep(f, body.get("evidence"));
        return a(201, Map.of("ids", List.of()));
    }

    private static Json json(String s) {
        try {
            return Json.parse(s);
        } catch (Json.BadJson e) {
            throw new IllegalStateException(e);
        }
    }

    public static Map<String, String> form(String s) {
        Map<String, String> all = new LinkedHashMap<>();
        for (String part : s.split("&")) {
            String[] is = part.split("=", 2);
            all.put(URLDecoder.decode(is[0], StandardCharsets.UTF_8), URLDecoder.decode(is[1], StandardCharsets.UTF_8));
        }
        return all;
    }

    private static String encode(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }

    private static String sha256(String s) {
        try {
            return Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.US_ASCII)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
