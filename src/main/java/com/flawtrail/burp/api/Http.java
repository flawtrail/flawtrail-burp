package com.flawtrail.burp.api;

import java.net.URI;
import java.util.Locale;
import java.util.Map;

/**
 * Sends one request and gives the answer. In Burp that is Burp's own HTTP (suite/BurpHttp says
 * why), in the tests it is Java's.
 *
 * <p>Whoever writes one checks certificates, and never follows a redirect: the key is in a header.
 */
public interface Http {
    /** Waits for the answer, so never call it on the thread of the window. */
    Answer send(Call call) throws NoAnswer;

    record Call(String method, URI address, Map<String, String> headers, String body) {
        /** Without what is in it: that can be a key. */
        @Override
        public String toString() {
            return method + " " + address.getPath();
        }
    }

    /** `headers` have their names in small letters. */
    record Answer(int status, Map<String, String> headers, String body) {
        public String header(String name) {
            return headers.getOrDefault(name.toLowerCase(Locale.ROOT), "");
        }

        @Override
        public String toString() {
            return "Answer " + status;
        }
    }

    /** Nothing came back. The server may still have got the request. */
    final class NoAnswer extends Exception {
        public NoAnswer(String message) {
            super(message);
        }
    }
}
