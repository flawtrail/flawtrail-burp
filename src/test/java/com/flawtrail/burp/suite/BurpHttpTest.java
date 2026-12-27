package com.flawtrail.burp.suite;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.flawtrail.burp.api.Http;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

class BurpHttpTest {
    private static String raw(Http.Call call) {
        return new String(BurpHttp.raw(call, "Flawtrail-for-Burp/1"), StandardCharsets.UTF_8);
    }

    @Test
    void writesARequestAsItGoesOut() {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Content-Type", "application/json");
        headers.put("Authorization", "Bearer mca_1");
        assertEquals("POST /api/v1/x?a=b%20c HTTP/1.1\r\nHost: a.example:8443\r\nUser-Agent: Flawtrail-for-Burp/1\r\nContent-Type: application/json\r\nAuthorization: Bearer mca_1\r\nContent-Length: 4\r\n\r\n\"å\"", raw(new Http.Call("POST", URI.create("https://a.example:8443/api/v1/x?a=b%20c"), headers, "\"å\"")));
        assertEquals("GET / HTTP/1.1\r\nHost: a.example\r\nUser-Agent: Flawtrail-for-Burp/1\r\n\r\n", raw(new Http.Call("GET", URI.create("https://a.example"), Map.of(), null)));
    }
}
