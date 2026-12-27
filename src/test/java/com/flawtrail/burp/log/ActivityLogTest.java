package com.flawtrail.burp.log;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.flawtrail.burp.api.Json;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class ActivityLogTest {
    private static final Instant NINE = Instant.parse("2026-12-27T09:00:00Z");
    private final ActivityLog log = new ActivityLog();

    @Test
    void sumsUpByToolAndHost() {
        for (int i = 0; i < 1500; i++) log.saw("Burp Intruder", "GET", "https://Portal.nordlys.example/api/orders/" + i + "?token=secret" + i, NINE.plusSeconds(i % 60));
        log.saw("Burp Repeater", "POST", "https://portal.nordlys.example/login", NINE);
        log.saw("Burp Repeater", "GET", "http://portal.nordlys.example:8080/", NINE);
        List<LogEntry> all = log.preview();
        assertEquals(3, all.size());
        LogEntry intruder = all.getFirst();
        assertEquals("Burp Intruder", intruder.tool());
        assertEquals("https://portal.nordlys.example", intruder.target());
        assertEquals(NINE, intruder.first());
        assertEquals(NINE.plusSeconds(59), intruder.last());
        assertEquals("1,500 requests, such as:\nGET /api/orders/0\nGET /api/orders/1\nGET /api/orders/2\nGET /api/orders/3\nGET /api/orders/4", intruder.description());
        assertEquals("1 request:\nPOST /login", all.get(1).description());
        assertFalse(Json.write(all.stream().map(LogEntry::json).toList()).contains("secret"));
    }

    @ParameterizedTest
    @CsvSource({
        "https://a.example, GET /",
        "https://a.example/a/b?c=d#e, GET /a/b",
        "https://a.example/reset/8d7f6a0c2b4e6f8a9d7c5b3a1f0e2d4c, GET /reset/…",
        "https://a.example/u/0b6f7c1e-1111-4222-8333-444455556666/edit, GET /u/0b6f7c1e-1111-4222-8333-444455556666/edit",
        "https://a.example/app;jsessionid=9F8E7D/x, GET /app/x",
        "https://a.example/v/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl, GET /v/…",
        "https://a.example/blog/how-to-test-a-web-application-properly, GET /blog/how-to-test-a-web-application-properly",
    })
    void examplesHaveNoSecretsInThem(String url, String example) {
        assertEquals(example, ActivityLog.example("GET", url));
    }

    @Test
    void keepsLinesUntilTheyArrived() {
        log.saw("Burp Repeater", "GET", "https://a.example/1", NINE);
        List<LogEntry> first = log.close();
        assertEquals(1, first.size());
        // It didn't arrive. Meanwhile there is more.
        log.saw("Burp Repeater", "GET", "https://a.example/2", NINE.plusSeconds(700));
        List<LogEntry> both = log.close();
        assertEquals(first.getFirst(), both.getFirst());
        assertEquals(2, both.stream().map(LogEntry::key).distinct().count());
        log.sent(both);
        assertTrue(log.preview().isEmpty());
    }

    @Test
    void leavesOutWhatSomebodyDoesNotWant() {
        log.saw("Burp Proxy", "GET", "https://a.example/", NINE);
        log.saw("Burp Proxy", "GET", "https://b.example/", NINE);
        log.leaveOut(List.of(log.preview().getFirst().key()));
        assertEquals(List.of("https://b.example"), log.preview().stream().map(LogEntry::target).toList());
    }

    @Test
    void aWideScanDoesNotFillTheLog() {
        for (int i = 0; i < 5000; i++) log.saw("Burp Scanner", "GET", "https://h" + i + ".example/", NINE);
        List<LogEntry> all = log.preview();
        assertEquals(151, all.size());
        assertEquals("more than 150 hosts", all.getLast().target());
        assertEquals(4850, all.getLast().requests());
    }

    @Test
    void whatIsNoAddressIsLeftAlone() {
        log.saw("Burp Repeater", "GET", "", NINE);
        assertTrue(log.preview().isEmpty());
    }
}
