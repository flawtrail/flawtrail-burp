package com.flawtrail.burp.proof;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.zip.DeflaterOutputStream;
import java.util.zip.GZIPOutputStream;
import org.junit.jupiter.api.Test;

class HttpTextTest {
    private static HttpText of(String head, byte[] body) {
        byte[] h = head.getBytes(StandardCharsets.UTF_8);
        byte[] all = new byte[h.length + body.length];
        System.arraycopy(h, 0, all, 0, h.length);
        System.arraycopy(body, 0, all, h.length, body.length);
        return HttpText.of(all, h.length, all.length);
    }

    private static final String OK = "HTTP/1.1 200 OK\r\n";

    @Test
    void readsTheAlphabetThatTheHeadNames() {
        HttpText t = of(OK + "Content-Type: text/html; charset=\"windows-1252\"\r\n\r\n", "blåbær €".getBytes(Charset.forName("windows-1252")));
        assertEquals("HTTP/1.1 200 OK\nContent-Type: text/html; charset=\"windows-1252\"", t.head());
        assertEquals("blåbær €", t.body());
        assertEquals("blåbær", of(OK + "\r\n", "blåbær".getBytes(StandardCharsets.UTF_8)).body());
        // It says one and sends another.
        assertEquals("blåbær", of(OK + "Content-Type: text/plain; charset=utf-8\r\n\r\n", "blåbær".getBytes(StandardCharsets.ISO_8859_1)).body());
        assertEquals("a", of(OK + "Content-Type: text/plain; charset=nonsense\r\n\r\n", "a".getBytes(StandardCharsets.UTF_8)).body());
    }

    @Test
    void opensWhatIsPacked() throws IOException {
        ByteArrayOutputStream gzip = new ByteArrayOutputStream();
        try (GZIPOutputStream g = new GZIPOutputStream(gzip)) {
            g.write("{\"ok\":true}".getBytes(StandardCharsets.UTF_8));
        }
        assertEquals("{\"ok\":true}", of(OK + "Content-Encoding: gzip\r\n\r\n", gzip.toByteArray()).body());
        ByteArrayOutputStream deflate = new ByteArrayOutputStream();
        try (DeflaterOutputStream d = new DeflaterOutputStream(deflate)) {
            d.write("hello".getBytes(StandardCharsets.UTF_8));
        }
        assertEquals("hello", of(OK + "content-encoding: deflate\r\n\r\n", deflate.toByteArray()).body());
        // Burp opened it, and the header is still there.
        assertEquals("plain", of(OK + "Content-Encoding: gzip\r\n\r\n", "plain".getBytes(StandardCharsets.UTF_8)).body());
    }

    @Test
    void aSmallFileCannotFillTheMemory() throws IOException {
        ByteArrayOutputStream bomb = new ByteArrayOutputStream();
        try (GZIPOutputStream g = new GZIPOutputStream(bomb)) {
            byte[] zeros = " ".repeat(1 << 20).getBytes(StandardCharsets.UTF_8);
            for (int i = 0; i < 64; i++) g.write(zeros);
        }
        assertEquals(HttpText.READ, of(OK + "Content-Encoding: gzip\r\n\r\n", bomb.toByteArray()).body().length());
    }

    @Test
    void leavesOutWhatIsNoText() {
        byte[] picture = new byte[2000];
        for (int i = 0; i < picture.length; i++) picture[i] = (byte) (i * 7);
        assertEquals("[2,000 bytes that aren't text were left out]", of(OK + "Content-Type: image/png\r\n\r\n", picture).body());
    }

    @Test
    void aNulStaysVisible() {
        assertEquals("file=a.php␀.png", of("POST / HTTP/1.1\r\n\r\n", "file=a.php\0.png".getBytes(StandardCharsets.UTF_8)).body());
    }

    @Test
    void saysHowMuchWasNotRead() {
        byte[] start = "GET / HTTP/1.1\r\n\r\nabc".getBytes(StandardCharsets.UTF_8);
        assertEquals(new HttpText("GET / HTTP/1.1", "abc", 100), HttpText.of(start, 18, start.length + 100));
        assertEquals(new HttpText("GET / HTTP/1.1", "", 0), HttpText.of("GET / HTTP/1.1\r\n\r\n".getBytes(StandardCharsets.UTF_8), 18, 18));
    }

    @Test
    void cutsToTheLimitAndSaysSo() {
        String body = "0123456789".repeat(100);
        assertEquals(body, Cut.body(body, 0, 1000, List.of()));
        assertEquals("0123456789\n[… 990 characters left out]", Cut.body(body, 0, 10, List.of()));
        assertEquals("0123456789\n[… 995 characters left out]", Cut.body(body, 5, 10, List.of()));
        // An emoji is two characters for Java, and half of one can't be sent.
        assertEquals("a\n[… 3 characters left out]", Cut.body("a😀b", 0, 2, List.of()));
    }

    @Test
    void keepsWhatSomebodyPointedAt() {
        String body = "a".repeat(50_000) + "THE PROOF" + "b".repeat(50_000);
        String cut = Cut.body(body, 0, 1000, List.of(new Cut.Place(50_000, 50_009)));
        assertTrue(cut.contains("THE PROOF"), cut);
        assertTrue(cut.length() < 1200, "" + cut.length());
        assertTrue(cut.startsWith("aaa") && cut.endsWith("characters left out]"));
        // Places next to each other, and one that is larger than everything.
        String many = Cut.body(body, 0, 1000, List.of(new Cut.Place(50_000, 50_003), new Cut.Place(50_004, 50_009), new Cut.Place(10, 99_000)));
        assertTrue(many.contains("THE PROOF"), many);
        assertTrue(many.length() < 1300, "" + many.length());
    }

    @Test
    void anExchangeAsItIsSent() {
        HttpText request = new HttpText("GET /api/orders/7?token=abc HTTP/1.1\nHost: shop.example\nCookie: a=b", "", 0);
        HttpText response = new HttpText("HTTP/1.1 200 OK\nDate: x\nContent-Type: text/plain", "x".repeat(200_000), 0);
        Exchange e = new Exchange("GET", "https://shop.example/api/orders/7?token=abc", 200, request, response, List.of(), List.of());
        assertEquals("GET /api/orders/7, answered 200", e.caption());
        assertEquals("GET https://shop.example/api/orders/7", e.target());
        assertEquals("GET /api/orders/7?token=abc HTTP/1.1\nHost: shop.example", e.request(true, false).text());
        assertEquals(request.head(), e.request(false, false).text());
        assertTrue(e.response(true, false).cut());
        assertTrue(e.response(true, false).text().length() < 17_000);
        String all = e.response(false, true).text();
        assertTrue(all.length() <= 64 * 1024 && all.length() > 64_000, "" + all.length());
    }
}
