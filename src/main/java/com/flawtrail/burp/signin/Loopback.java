package com.flawtrail.burp.signin;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Waits on this computer for the browser to come back from the page with Allow. Only programs
 * here reach it, on a port that is free now, and it stops after one answer.
 *
 * <p>Written on a plain socket: Burp's own Java may come without a web server in it.
 */
final class Loopback implements AutoCloseable {
    private static final int LONGEST = 16 * 1024;
    private final ServerSocket socket;
    private final String state;
    private final CompletableFuture<Map<String, String>> answer = new CompletableFuture<>();
    private final Semaphore room = new Semaphore(16);

    /** `state` is what the right answer brings along. Another one is not for us, and we go on waiting. */
    Loopback(String state) throws IOException {
        this.state = state;
        socket = new ServerSocket(0, 16, InetAddress.getByAddress(new byte[] {127, 0, 0, 1}));
        daemon(this::listen);
    }

    String address() {
        return "http://127.0.0.1:" + socket.getLocalPort() + "/callback";
    }

    /** What the browser brought. Null: nobody came in time, or it was closed. */
    Map<String, String> await(Duration atMost) throws InterruptedException {
        try {
            return answer.get(atMost.toMillis(), TimeUnit.MILLISECONDS);
        } catch (TimeoutException | ExecutionException e) {
            return null;
        } finally {
            close();
        }
    }

    @Override
    public void close() {
        answer.complete(null);
        try {
            socket.close();
        } catch (IOException e) {
            // Then it is closed already.
        }
    }

    private static void daemon(Runnable run) {
        Thread t = new Thread(run, "Flawtrail: waits for the browser");
        t.setDaemon(true);
        t.start();
    }

    private void listen() {
        while (!socket.isClosed()) {
            try {
                Socket one = socket.accept();
                // A browser opens connections that it never uses, so one doesn't hold up the next.
                if (room.tryAcquire()) daemon(() -> serve(one));
                else one.close();
            } catch (IOException e) {
                return;
            }
        }
    }

    private void serve(Socket one) {
        try (one) {
            one.setSoTimeout(10_000);
            String[] line = firstLine(one.getInputStream()).split(" ");
            Map<String, String> query = line.length == 3 && line[0].equals("GET") ? queryOf(line[1]) : null;
            boolean ours = query != null && state.equals(query.get("state"));
            byte[] page = page(!ours ? "Nothing to see here." : query.containsKey("code") ? "Done. You can close this page and go back to Burp." : "Burp wasn't connected. You can close this page.").getBytes(StandardCharsets.UTF_8);
            String head = "HTTP/1.1 " + (ours ? "200 OK" : "404 Not Found") + "\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: " + page.length
                + "\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; style-src 'unsafe-inline'\r\nConnection: close\r\n\r\n";
            one.getOutputStream().write(head.getBytes(StandardCharsets.US_ASCII));
            one.getOutputStream().write(page);
            one.getOutputStream().flush();
            // After the page: it stops as soon as somebody has the answer.
            if (ours) answer.complete(query);
        } catch (IOException | IllegalArgumentException e) {
            // Not a browser, or one that went away. The right one can still come.
        } finally {
            room.release();
        }
    }

    /** Reads the whole head too: a browser that is still sending would see an error instead of the page. */
    private static String firstLine(InputStream in) throws IOException {
        StringBuilder head = new StringBuilder();
        while (head.length() < LONGEST && head.indexOf("\r\n\r\n", Math.max(0, head.length() - 4)) < 0) {
            int c = in.read();
            if (c < 0) break;
            head.append((char) c);
        }
        int end = head.indexOf("\r\n");
        return end < 0 ? "" : head.substring(0, end);
    }

    /** Null: another page than the one we are waiting for. */
    private static Map<String, String> queryOf(String target) {
        URI uri = URI.create(target);
        if (!"/callback".equals(uri.getPath()) || uri.getRawQuery() == null) return null;
        Map<String, String> all = new LinkedHashMap<>();
        for (String part : uri.getRawQuery().split("&")) {
            int is = part.indexOf('=');
            if (is > 0) all.put(decode(part.substring(0, is)), decode(part.substring(is + 1)));
        }
        return all;
    }

    private static String decode(String s) {
        return URLDecoder.decode(s, StandardCharsets.UTF_8);
    }

    private static String page(String says) {
        return "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>Flawtrail for Burp</title>"
            + "<style>:root{color-scheme:light dark}body{font:1rem/1.5 system-ui,sans-serif;display:grid;place-items:center;min-height:90vh;margin:0;padding:1rem;background:light-dark(#f6f7fb,#11121c);color:light-dark(#1c2035,#f2f2fb)}</style>"
            + "<p>" + says + "</p></html>";
    }
}
