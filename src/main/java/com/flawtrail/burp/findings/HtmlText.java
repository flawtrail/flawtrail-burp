package com.flawtrail.burp.findings;

import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Burp's texts about an issue have a little HTML in them. Flawtrail takes plain text, in which
 * an empty line is a new paragraph and "- " a list.
 */
public final class HtmlText {
    private static final Pattern PIECE = Pattern.compile("<!--.*?-->|<(/?)([a-zA-Z][a-zA-Z0-9]*)\\b[^>]*>|&(#x?[0-9a-fA-F]{1,6}|[a-zA-Z]{2,8});", Pattern.DOTALL);
    private static final Map<String, String> NAMED = Map.of("lt", "<", "gt", ">", "amp", "&", "quot", "\"", "apos", "'", "nbsp", " ", "ndash", "–", "mdash", "—", "hellip", "…", "bull", "•");

    private HtmlText() {}

    public static String of(String html) {
        if (html == null || html.isBlank()) return "";
        StringBuilder out = new StringBuilder();
        Matcher m = PIECE.matcher(html);
        int at = 0;
        boolean asIs = false;
        while (m.find()) {
            words(html.substring(at, m.start()), asIs, out);
            at = m.end();
            if (m.group(3) != null) out.append(letter(m.group(3), m.group()));
            else if (m.group(2) != null) {
                String tag = m.group(2).toLowerCase(Locale.ROOT);
                boolean ends = !m.group(1).isEmpty();
                switch (tag) {
                    case "br" -> out.append('\n');
                    case "p", "div", "ul", "ol", "table", "h1", "h2", "h3", "h4" -> out.append("\n\n");
                    case "pre" -> {
                        out.append("\n\n");
                        asIs = !ends;
                    }
                    case "li" -> out.append(ends ? "" : "\n- ");
                    case "tr" -> out.append('\n');
                    case "td", "th" -> out.append(ends ? " " : "");
                    default -> {}
                }
            }
        }
        words(html.substring(at), asIs, out);
        return out.toString().replace("\r", "").replaceAll("[ \\t]*\\n[ \\t]*", "\n").replaceAll("\\n{3,}", "\n\n").strip();
    }

    private static void words(String text, boolean asIs, StringBuilder out) {
        out.append(asIs ? text : text.replaceAll("\\s+", " "));
    }

    private static String letter(String name, String all) {
        if (!name.startsWith("#")) return NAMED.getOrDefault(name.toLowerCase(Locale.ROOT), all);
        try {
            boolean hex = name.length() > 1 && Character.toLowerCase(name.charAt(1)) == 'x';
            int code = Integer.parseInt(name.substring(hex ? 2 : 1), hex ? 16 : 10);
            return Character.isValidCodePoint(code) && code >= 0x20 && !Character.isISOControl(code) ? Character.toString(code) : " ";
        } catch (NumberFormatException e) {
            return all;
        }
    }
}
