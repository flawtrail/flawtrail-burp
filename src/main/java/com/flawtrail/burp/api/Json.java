package com.flawtrail.burp.api;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * JSON, read and written. Burp has a helper for this too, but it only works inside Burp, and
 * then no test could run without it.
 *
 * <p>A value that isn't there is empty rather than an error: the server may be older or newer
 * than this extension.
 */
public final class Json {
    private static final int MAX_DEPTH = 100;
    private static final Json NOTHING = new Json(null);

    /** A Map, List, String, Double, Boolean or null. */
    private final Object value;

    private Json(Object value) {
        this.value = value;
    }

    /** It isn't JSON. Says where, and never what: it can hold a key. */
    public static final class BadJson extends Exception {
        BadJson(int at) {
            super("Not JSON, from character " + at + ".");
        }
    }

    public static Json parse(String text) throws BadJson {
        Reader r = new Reader(text);
        Object value = r.value(0);
        r.space();
        if (r.at != text.length()) throw new BadJson(r.at);
        return new Json(value);
    }

    /** The field of an object, or an empty value. */
    public Json get(String name) {
        return value instanceof Map<?, ?> map && map.get(name) != null ? new Json(map.get(name)) : NOTHING;
    }

    public boolean has(String name) {
        return value instanceof Map<?, ?> map && map.get(name) != null;
    }

    public boolean isObject() {
        return value instanceof Map;
    }

    /** The items of a list. Anything else has none. */
    public List<Json> list() {
        if (!(value instanceof List<?> items)) return List.of();
        List<Json> all = new ArrayList<>(items.size());
        for (Object item : items) all.add(new Json(item));
        return all;
    }

    /** The texts in a list. */
    public List<String> texts() {
        return list().stream().map(Json::text).filter(s -> !s.isEmpty()).toList();
    }

    /** "" when it is something else. */
    public String text() {
        return value instanceof String s ? s : "";
    }

    public boolean isTrue() {
        return Boolean.TRUE.equals(value);
    }

    public long number(long otherwise) {
        return value instanceof Double d ? d.longValue() : otherwise;
    }

    @Override
    public String toString() {
        return write(value);
    }

    /** Writes Maps, Iterables, Strings, numbers, Booleans and null. */
    public static String write(Object value) {
        StringBuilder out = new StringBuilder();
        write(value, out);
        return out.toString();
    }

    private static void write(Object value, StringBuilder out) {
        switch (value) {
            case null -> out.append("null");
            case Json json -> write(json.value, out);
            case Map<?, ?> map -> {
                out.append('{');
                String comma = "";
                for (Map.Entry<?, ?> e : map.entrySet()) {
                    out.append(comma);
                    writeText(String.valueOf(e.getKey()), out);
                    out.append(':');
                    write(e.getValue(), out);
                    comma = ",";
                }
                out.append('}');
            }
            case Iterable<?> items -> {
                out.append('[');
                String comma = "";
                for (Object item : items) {
                    out.append(comma);
                    write(item, out);
                    comma = ",";
                }
                out.append(']');
            }
            case Boolean b -> out.append(b);
            case Double d when d == Math.rint(d) && Math.abs(d) < 1e15 -> out.append(d.longValue());
            case Number n -> out.append(n);
            default -> writeText(value.toString(), out);
        }
    }

    private static void writeText(String s, StringBuilder out) {
        out.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    boolean pair = Character.isHighSurrogate(c) && i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1));
                    if (pair) out.append(c).append(s.charAt(++i));
                    // Half a character can't be sent as UTF-8.
                    else if (c < 0x20 || Character.isSurrogate(c)) out.append(String.format("\\u%04x", (int) c));
                    else out.append(c);
                }
            }
        }
        out.append('"');
    }

    private static final class Reader {
        private final String s;
        private int at;

        Reader(String s) {
            this.s = s;
        }

        private void space() {
            while (at < s.length() && " \t\r\n".indexOf(s.charAt(at)) >= 0) at++;
        }

        private char next() throws BadJson {
            if (at >= s.length()) throw new BadJson(at);
            return s.charAt(at++);
        }

        private void expect(char c) throws BadJson {
            space();
            if (next() != c) throw new BadJson(at - 1);
        }

        private boolean take(char c) {
            space();
            if (at >= s.length() || s.charAt(at) != c) return false;
            at++;
            return true;
        }

        private Object word(String word, Object means) throws BadJson {
            if (!s.startsWith(word, at)) throw new BadJson(at);
            at += word.length();
            return means;
        }

        Object value(int depth) throws BadJson {
            if (depth > MAX_DEPTH) throw new BadJson(at);
            space();
            if (at >= s.length()) throw new BadJson(at);
            return switch (s.charAt(at)) {
                case '{' -> object(depth);
                case '[' -> list(depth);
                case '"' -> text();
                case 't' -> word("true", true);
                case 'f' -> word("false", false);
                case 'n' -> word("null", null);
                default -> number();
            };
        }

        private Map<String, Object> object(int depth) throws BadJson {
            Map<String, Object> all = new LinkedHashMap<>();
            expect('{');
            if (take('}')) return all;
            do {
                space();
                if (at >= s.length() || s.charAt(at) != '"') throw new BadJson(at);
                String name = text();
                expect(':');
                all.put(name, value(depth + 1));
            } while (take(','));
            expect('}');
            return all;
        }

        private List<Object> list(int depth) throws BadJson {
            List<Object> all = new ArrayList<>();
            expect('[');
            if (take(']')) return all;
            do all.add(value(depth + 1));
            while (take(','));
            expect(']');
            return all;
        }

        private String text() throws BadJson {
            StringBuilder out = new StringBuilder();
            at++;
            while (true) {
                char c = next();
                if (c == '"') return out.toString();
                if (c < 0x20) throw new BadJson(at - 1);
                if (c != '\\') {
                    out.append(c);
                    continue;
                }
                char e = next();
                switch (e) {
                    case '"', '\\', '/' -> out.append(e);
                    case 'b' -> out.append('\b');
                    case 'f' -> out.append('\f');
                    case 'n' -> out.append('\n');
                    case 'r' -> out.append('\r');
                    case 't' -> out.append('\t');
                    case 'u' -> out.append(fourDigits());
                    default -> throw new BadJson(at - 1);
                }
            }
        }

        private char fourDigits() throws BadJson {
            int code = 0;
            for (int i = 0; i < 4; i++) {
                int digit = Character.digit(next(), 16);
                if (digit < 0) throw new BadJson(at - 1);
                code = code * 16 + digit;
            }
            return (char) code;
        }

        private Double number() throws BadJson {
            int from = at;
            while (at < s.length() && "+-.0123456789eE".indexOf(s.charAt(at)) >= 0) at++;
            String n = s.substring(from, at);
            if (n.length() > 400 || !n.matches("-?(?:0|[1-9]\\d*)(?:\\.\\d+)?(?:[eE][+-]?\\d+)?")) throw new BadJson(from);
            return Double.valueOf(n);
        }
    }
}
