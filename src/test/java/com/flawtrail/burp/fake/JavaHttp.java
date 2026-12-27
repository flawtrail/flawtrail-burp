package com.flawtrail.burp.fake;

import com.flawtrail.burp.api.Http;
import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

/** Stands in for Burp's HTTP. */
public final class JavaHttp implements Http {
    private final HttpClient client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).followRedirects(HttpClient.Redirect.NEVER).connectTimeout(Duration.ofSeconds(5)).build();

    @Override
    public Answer send(Call call) throws NoAnswer {
        HttpRequest.Builder b = HttpRequest.newBuilder(call.address()).timeout(Duration.ofSeconds(60));
        call.headers().forEach(b::header);
        b.method(call.method(), call.body() == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(call.body()));
        try {
            HttpResponse<String> r = client.send(b.build(), HttpResponse.BodyHandlers.ofString());
            Map<String, String> headers = new LinkedHashMap<>();
            r.headers().map().forEach((name, values) -> headers.put(name, values.getFirst()));
            return new Answer(r.statusCode(), headers, r.body());
        } catch (IOException e) {
            throw new NoAnswer(call.address().getHost() + " doesn't answer.");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new NoAnswer("Stopped.");
        }
    }
}
