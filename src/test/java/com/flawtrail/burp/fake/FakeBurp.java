package com.flawtrail.burp.fake;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.Marker;
import burp.api.montoya.core.Range;
import burp.api.montoya.core.Registration;
import burp.api.montoya.core.ToolSource;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.extension.Extension;
import burp.api.montoya.extension.ExtensionUnloadingHandler;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.RedirectionMode;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.requests.MalformedRequestException;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.internal.MontoyaObjectFactory;
import burp.api.montoya.internal.ObjectFactoryLocator;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.persistence.PersistedObject;
import burp.api.montoya.persistence.Persistence;
import burp.api.montoya.persistence.Preferences;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueDefinition;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scope.Scope;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.ui.contextmenu.AuditIssueContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import com.flawtrail.burp.api.Http;
import java.awt.Component;
import java.awt.EventQueue;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * As much of Burp as the extension uses. It is made of the interfaces of Burp's API, so that a
 * call that isn't expected fails rather than being overlooked.
 */
public final class FakeBurp {
    public final Map<String, String> preferences = new ConcurrentHashMap<>();
    public final Map<String, String> project = new ConcurrentHashMap<>();
    public final List<String> errors = new CopyOnWriteArrayList<>();
    public volatile HttpHandler handler;
    public volatile ContextMenuItemsProvider menu;
    public volatile Component tab;
    public volatile ExtensionUnloadingHandler unload;
    public volatile String name;
    private final Http http = new JavaHttp();

    public FakeBurp() {
        ObjectFactoryLocator.FACTORY = of(MontoyaObjectFactory.class, (self, m, a) -> switch (m.getName()) {
            case "httpService" -> service((String) a[0], (int) a[1], (boolean) a[2]);
            case "byteArray" -> a[0] instanceof String s ? bytes(s.getBytes(StandardCharsets.UTF_8)) : bytes((byte[]) a[0]);
            case "httpRequest" -> request((HttpService) a[0], ((ByteArray) a[1]).getBytes());
            case "requestOptions" -> options("");
            case "requestResult" -> action((HttpRequest) a[0]);
            default -> throw new UnsupportedOperationException(m.toString());
        });
    }

    @SuppressWarnings("unchecked")
    private static <T> T of(Class<T> type, InvocationHandler does) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, (self, m, a) -> switch (m.getName()) {
            case "hashCode" -> System.identityHashCode(self);
            case "equals" -> self == a[0];
            case "toString" -> type.getSimpleName();
            default -> m.isDefault() ? InvocationHandler.invokeDefault(self, m, a) : does.invoke(self, m, a);
        });
    }

    /** Answers by the name of the method. Anything else fails. */
    private static <T> T answers(Class<T> type, Map<String, ?> all) {
        return of(type, (self, m, a) -> {
            if (all.containsKey(m.getName())) return all.get(m.getName());
            throw new UnsupportedOperationException(m.toString());
        });
    }

    public MontoyaApi api() {
        Registration registration = of(Registration.class, (self, m, a) -> {
            if (m.getName().equals("deregister")) handler = null;
            return m.getName().equals("isRegistered") ? true : null;
        });
        Map<String, Object> parts = new LinkedHashMap<>();
        parts.put("extension", of(Extension.class, (self, m, a) -> switch (m.getName()) {
            case "setName" -> {
                name = (String) a[0];
                yield null;
            }
            case "registerUnloadingHandler" -> {
                unload = (ExtensionUnloadingHandler) a[0];
                yield of(Registration.class, (s, n, b) -> null);
            }
            default -> throw new UnsupportedOperationException(m.toString());
        }));
        parts.put("logging", of(Logging.class, (self, m, a) -> {
            errors.add(String.valueOf(a[0]));
            return null;
        }));
        parts.put("http", of(burp.api.montoya.http.Http.class, (self, m, a) -> switch (m.getName()) {
            case "registerHttpHandler" -> {
                handler = (HttpHandler) a[0];
                yield registration;
            }
            case "sendRequest" -> {
                if (EventQueue.isDispatchThread()) throw new IllegalStateException("Burp refuses this on the thread of the window.");
                if (!a[1].toString().equals("[tls, never, timeout]")) throw new IllegalStateException("With other options: " + a[1]);
                yield sent((HttpRequest) a[0]);
            }
            default -> throw new UnsupportedOperationException(m.toString());
        }));
        parts.put("persistence", answers(Persistence.class, Map.of("preferences", texts(Preferences.class, preferences), "extensionData", texts(PersistedObject.class, project))));
        parts.put("scope", answers(Scope.class, Map.of("isInScope", false)));
        parts.put("userInterface", of(UserInterface.class, (self, m, a) -> switch (m.getName()) {
            case "registerContextMenuItemsProvider" -> {
                menu = (ContextMenuItemsProvider) a[0];
                yield of(Registration.class, (s, n, b) -> menu = null);
            }
            case "registerSuiteTab" -> {
                tab = (Component) a[1];
                yield of(Registration.class, (s, n, b) -> null);
            }
            default -> throw new UnsupportedOperationException(m.toString());
        }));
        return answers(MontoyaApi.class, parts);
    }

    private static <T> T texts(Class<T> type, Map<String, String> all) {
        return of(type, (self, m, a) -> switch (m.getName()) {
            case "getString" -> all.get((String) a[0]);
            case "setString" -> {
                all.put((String) a[0], (String) a[1]);
                yield null;
            }
            case "deleteString" -> {
                all.remove((String) a[0]);
                yield null;
            }
            default -> throw new UnsupportedOperationException(m.toString());
        });
    }

    private static RequestOptions options(String so) {
        return (RequestOptions) Proxy.newProxyInstance(FakeBurp.class.getClassLoader(), new Class<?>[] {RequestOptions.class}, (self, m, a) -> switch (m.getName()) {
            case "withUpstreamTLSVerification" -> options(so + "tls");
            case "withRedirectionMode" -> options(so + (a[0] == RedirectionMode.NEVER ? ", never" : ", follows"));
            case "withResponseTimeout" -> options(so + ", timeout");
            case "toString" -> "[" + so + "]";
            default -> throw new UnsupportedOperationException(m.toString());
        });
    }

    private static HttpService service(String host, int port, boolean secure) {
        return of(HttpService.class, (self, m, a) -> switch (m.getName()) {
            case "host" -> host;
            case "port" -> port;
            case "secure" -> secure;
            default -> throw new UnsupportedOperationException(m.toString());
        });
    }

    private HttpRequestResponse sent(HttpRequest r) {
        String[] raw = new String(r.toByteArray().getBytes(), StandardCharsets.UTF_8).split("\r\n\r\n", 2);
        String[] lines = raw[0].split("\r\n");
        Map<String, String> headers = new LinkedHashMap<>();
        for (String line : Arrays.asList(lines).subList(1, lines.length)) {
            // Java writes these itself.
            if (!line.matches("(?i)(host|content-length):.*")) headers.put(line.split(": ", 2)[0], line.split(": ", 2)[1]);
        }
        HttpService s = r.httpService();
        URI to = URI.create((s.secure() ? "https" : "http") + "://" + s.host() + ":" + s.port() + lines[0].split(" ")[1]);
        try {
            Http.Answer a = http.send(new Http.Call(lines[0].split(" ")[0], to, headers, raw[1].isEmpty() ? null : raw[1]));
            StringBuilder head = new StringBuilder("HTTP/1.1 " + a.status() + " OK\r\n");
            a.headers().forEach((name, value) -> head.append(name).append(": ").append(value).append("\r\n"));
            return both(r, response((head + "\r\n" + a.body()).getBytes(StandardCharsets.UTF_8)), List.of());
        } catch (Http.NoAnswer e) {
            return both(r, null, List.of());
        }
    }

    private static int bodyAt(byte[] raw) {
        int at = new String(raw, StandardCharsets.ISO_8859_1).indexOf("\r\n\r\n");
        return at < 0 ? raw.length : at + 4;
    }

    private static ByteArray bytes(byte[] raw) {
        return of(ByteArray.class, (self, m, a) -> switch (m.getName()) {
            case "getBytes" -> raw;
            case "length" -> raw.length;
            case "subArray" -> bytes(Arrays.copyOfRange(raw, (int) a[0], (int) a[1]));
            default -> throw new UnsupportedOperationException(m.toString());
        });
    }

    /** A request to `service`. Null: Burp knows no address for it, and then has no URL either. */
    public static HttpRequest request(HttpService service, byte[] raw) {
        return of(HttpRequest.class, (self, m, a) -> switch (m.getName()) {
            case "toByteArray" -> bytes(raw);
            case "bodyOffset" -> bodyAt(raw);
            case "httpService" -> service;
            case "method" -> new String(raw, StandardCharsets.ISO_8859_1).split(" ")[0];
            case "url" -> {
                if (service == null) throw new MalformedRequestException("No service.");
                boolean usual = service.port() == (service.secure() ? 443 : 80);
                yield (service.secure() ? "https" : "http") + "://" + service.host() + (usual ? "" : ":" + service.port()) + new String(raw, StandardCharsets.ISO_8859_1).split(" ")[1];
            }
            default -> throw new UnsupportedOperationException(m.toString());
        });
    }

    public static HttpRequest request(String url, String... headers) {
        URI u = URI.create(url);
        boolean secure = u.getScheme().equals("https");
        String path = u.getRawPath() + (u.getRawQuery() == null ? "" : "?" + u.getRawQuery());
        String raw = "GET " + path + " HTTP/1.1\r\nHost: " + u.getAuthority() + "\r\n" + String.join("", Arrays.stream(headers).map(h -> h + "\r\n").toList()) + "\r\n";
        return request(service(u.getHost(), u.getPort() < 0 ? secure ? 443 : 80 : u.getPort(), secure), raw.getBytes(StandardCharsets.UTF_8));
    }

    public static HttpResponse response(byte[] raw) {
        return of(HttpResponse.class, (self, m, a) -> switch (m.getName()) {
            case "toByteArray" -> bytes(raw);
            case "bodyOffset" -> bodyAt(raw);
            case "body" -> bytes(Arrays.copyOfRange(raw, bodyAt(raw), raw.length));
            case "statusCode" -> Short.parseShort(new String(raw, StandardCharsets.ISO_8859_1).split(" ")[1]);
            case "headers" -> new String(raw, 0, bodyAt(raw), StandardCharsets.UTF_8).lines().skip(1).filter(l -> l.contains(": ")).map(l -> answers(HttpHeader.class, Map.of("name", l.split(": ", 2)[0], "value", l.split(": ", 2)[1]))).toList();
            default -> throw new UnsupportedOperationException(m.toString());
        });
    }

    public static HttpRequestResponse both(HttpRequest request, HttpResponse response, List<Range> marked) {
        Map<String, Object> all = new LinkedHashMap<>();
        all.put("request", request);
        all.put("response", response);
        all.put("hasResponse", response != null);
        all.put("requestMarkers", List.of());
        all.put("responseMarkers", marked.stream().map(r -> answers(Marker.class, Map.of("range", r))).toList());
        return answers(HttpRequestResponse.class, all);
    }

    public static HttpRequestResponse both(String url, String body, String... headers) {
        return both(request(url, headers), response(("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nDate: now\r\nSet-Cookie: session=8f1c2; HttpOnly\r\n\r\n" + body).getBytes(StandardCharsets.UTF_8)), List.of());
    }

    public static Range range(int from, int to) {
        return answers(Range.class, Map.of("startIndexInclusive", from, "endIndexExclusive", to));
    }

    public static AuditIssue issue(int type, String name, AuditIssueSeverity severity, String url, String detail, HttpRequestResponse... proof) {
        Map<String, Object> d = Map.of("typeIndex", type, "background", "<p>Input ends up in a query to the database.</p>", "remediation", "<p>Use parameterised queries.</p>");
        Map<String, Object> all = new LinkedHashMap<>(Map.of("name", name, "severity", severity, "confidence", AuditIssueConfidence.FIRM, "baseUrl", url, "detail", detail, "requestResponses", List.of(proof), "definition", answers(AuditIssueDefinition.class, d)));
        // Burp gives null where it has nothing to say.
        all.put("remediation", null);
        return answers(AuditIssue.class, all);
    }

    private static RequestToBeSentAction action(HttpRequest request) {
        return answers(RequestToBeSentAction.class, Map.of("request", request));
    }

    /** A tool of Burp sends something, and the extension hears of it if it listens. */
    public void sends(ToolType tool, String url) {
        HttpHandler h = handler;
        if (h == null) return;
        HttpRequest r = request(url, "Cookie: session=secret");
        h.handleHttpRequestToBeSent(of(HttpRequestToBeSent.class, (self, m, a) -> m.getName().equals("toolSource")
            ? answers(ToolSource.class, Map.of("toolType", tool))
            : Proxy.getInvocationHandler(r).invoke(r, HttpRequest.class.getMethod(m.getName(), m.getParameterTypes()), a)));
    }

    public List<Component> rightClick(HttpRequestResponse... chosen) {
        return menu.provideMenuItems(answers(ContextMenuEvent.class, Map.of("messageEditorRequestResponse", Optional.empty(), "selectedRequestResponses", List.of(chosen))));
    }

    public List<Component> rightClickOnIssues(AuditIssue... chosen) {
        return menu.provideMenuItems(answers(AuditIssueContextMenuEvent.class, Map.of("selectedIssues", List.of(chosen))));
    }
}
