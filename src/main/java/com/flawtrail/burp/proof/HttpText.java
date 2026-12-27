package com.flawtrail.burp.proof;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;
import java.util.zip.InflaterInputStream;

/**
 * An HTTP message as text. `more` counts what came after `body` and wasn't read, because it is
 * far more than a finding can hold.
 */
public record HttpText(String head, String body, long more) {
    public static final HttpText NONE = new HttpText("", "", 0);
    /** So much of a message is read. */
    public static final int READ = 1024 * 1024;

    private static final Pattern CHARSET = Pattern.compile("(?im)^content-type\\s*:[^\\r\\n]*charset\\s*=\\s*\"?([\\w.:-]+)");
    private static final Pattern PACKED = Pattern.compile("(?im)^content-encoding\\s*:\\s*(gzip|x-gzip|deflate)\\s*$");

    /** `bytes` is the message, or its beginning when `length`, all of it, is more. `bodyAt` is where the body starts. */
    public static HttpText of(byte[] bytes, int bodyAt, long length) {
        int at = Math.clamp(bodyAt, 0, bytes.length);
        String head = lines(decode(bytes, 0, at, null)).stripTrailing();
        byte[] body = Arrays.copyOfRange(bytes, at, bytes.length);
        long more = Math.max(0, length - bytes.length);
        Matcher packed = PACKED.matcher(head);
        if (packed.find()) {
            byte[] open = unpacked(body, packed.group(1));
            if (open != null) {
                body = open;
                more = 0;
            }
        }
        if (body.length > 0 && !isText(body)) return new HttpText(head, String.format(Locale.ROOT, "[%,d bytes that aren't text were left out]", body.length + more), 0);
        Matcher charset = CHARSET.matcher(head);
        return new HttpText(head, lines(decode(body, 0, body.length, charset.find() ? charset.group(1) : null)), more);
    }

    public boolean isEmpty() {
        return head.isEmpty() && body.isEmpty();
    }

    /** Where a place in the body of the message is in `body`. It is about right, which is enough to show what is around it. */
    public static int inText(byte[] bytes, int bodyAt, int place) {
        int at = Math.clamp(bodyAt, 0, bytes.length);
        return lines(decode(bytes, at, Math.clamp(place, at, bytes.length), null)).length();
    }

    /** One kind of line break. And no NUL, which a database can't hold. */
    private static String lines(String s) {
        return s.replace("\r\n", "\n").replace('\r', '\n').replace('\0', '␀');
    }

    private static String decode(byte[] bytes, int from, int to, String named) {
        ByteBuffer some = ByteBuffer.wrap(bytes, from, to - from);
        try {
            Charset charset = named == null ? StandardCharsets.UTF_8 : Charset.forName(named);
            if (!charset.equals(StandardCharsets.UTF_8)) return charset.decode(some).toString();
        } catch (IllegalArgumentException e) {
            // A name that isn't one. Most of them mean UTF-8.
        }
        try {
            return StandardCharsets.UTF_8.newDecoder().decode(some.duplicate()).toString();
        } catch (CharacterCodingException e) {
            // Cut in the middle of the last character, or another alphabet.
            String text = StandardCharsets.UTF_8.decode(some.duplicate()).toString();
            int wrong = text.indexOf('\uFFFD');
            return wrong >= text.length() - 1 ? text.substring(0, wrong) : StandardCharsets.ISO_8859_1.decode(some).toString();
        }
    }

    private static boolean isText(byte[] body) {
        int odd = 0;
        int look = Math.min(body.length, 8192);
        for (int i = 0; i < look; i++) {
            int b = body[i] & 0xff;
            if (b < 0x20 && b != '\n' && b != '\r' && b != '\t' && b != 0x1b && b != '\f') odd++;
        }
        // A few are an attack. Many are a picture.
        return odd <= 8 || odd * 50 < look;
    }

    /** Null: it wasn't packed after all, or what was read isn't enough to open it. Burp often opened it already and left the header. */
    private static byte[] unpacked(byte[] body, String how) {
        try (InputStream in = how.endsWith("gzip") ? new GZIPInputStream(new ByteArrayInputStream(body)) : new InflaterInputStream(new ByteArrayInputStream(body))) {
            return in.readNBytes(READ);
        } catch (IOException e) {
            return null;
        }
    }
}
