package com.flawtrail.burp.suite;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.RedirectionMode;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.flawtrail.burp.api.Http;
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Burp's own HTTP, and not Java's. It goes the way out that somebody set up in Burp, through an
 * upstream proxy or with a client certificate, and trusts the certificate authorities added
 * there. Such calls are in no proxy history, no site map and no project file. Burp's Logger does
 * show them, as it does for every extension, for as long as Burp is open.
 */
final class BurpHttp implements Http {
    private static final long PATIENCE_MS = 30_000;
    private final burp.api.montoya.http.Http burp;
    private final String us;

    BurpHttp(burp.api.montoya.http.Http burp, String version) {
        this.burp = burp;
        us = "Flawtrail-for-Burp/" + version;
    }

    @Override
    public Answer send(Call call) throws NoAnswer {
        URI to = call.address();
        boolean https = to.getScheme().equals("https");
        int port = to.getPort() > 0 ? to.getPort() : https ? 443 : 80;
        HttpRequestResponse both;
        try {
            HttpRequest request = HttpRequest.httpRequest(HttpService.httpService(to.getHost(), port, https), ByteArray.byteArray(raw(call, us)));
            // Burp checks no certificates unless one asks for it, and the key must not go anywhere else.
            both = burp.sendRequest(request, RequestOptions.requestOptions().withUpstreamTLSVerification().withRedirectionMode(RedirectionMode.NEVER).withResponseTimeout(PATIENCE_MS));
        } catch (RuntimeException e) {
            // Without what it says: that may have the request in it, with the key.
            throw noAnswer(to, https);
        }
        if (both == null || !both.hasResponse()) throw noAnswer(to, https);
        return answer(both.response());
    }

    private static NoAnswer noAnswer(URI to, boolean https) {
        return new NoAnswer(to.getScheme() + "://" + to.getRawAuthority() + " doesn't answer. Check the network" + (https
            ? ". If its certificate is from your own authority, add that one in Burp's settings, under Network, TLS." : ", and that Flawtrail runs."));
    }

    static byte[] raw(Call call, String us) {
        byte[] body = call.body() == null ? new byte[0] : call.body().getBytes(StandardCharsets.UTF_8);
        URI to = call.address();
        StringBuilder head = new StringBuilder();
        head.append(call.method()).append(' ').append(to.getRawPath().isEmpty() ? "/" : to.getRawPath()).append(to.getRawQuery() == null ? "" : "?" + to.getRawQuery()).append(" HTTP/1.1\r\n");
        head.append("Host: ").append(to.getRawAuthority()).append("\r\n");
        head.append("User-Agent: ").append(us).append("\r\n");
        call.headers().forEach((name, value) -> head.append(name).append(": ").append(value).append("\r\n"));
        if (call.body() != null) head.append("Content-Length: ").append(body.length).append("\r\n");
        head.append("\r\n");
        ByteArrayOutputStream all = new ByteArrayOutputStream();
        all.writeBytes(head.toString().getBytes(StandardCharsets.UTF_8));
        all.writeBytes(body);
        return all.toByteArray();
    }

    private static Answer answer(HttpResponse response) {
        Map<String, String> headers = new LinkedHashMap<>();
        for (HttpHeader h : response.headers()) headers.putIfAbsent(h.name().toLowerCase(Locale.ROOT), h.value());
        return new Answer(response.statusCode(), headers, new String(response.body().getBytes(), StandardCharsets.UTF_8));
    }
}
