package com.flawtrail.burp.api;

/** Something didn't work. The message is for the person: what went wrong, and what to do. */
public final class Problem extends Exception {
    public enum Kind {
        /** Nobody answered, or the server was busy. It can work later, as it is. */
        LATER,
        /** The connection has ended. They have to connect again. */
        SIGNED_OUT,
        /** It won't work as it is. */
        NO,
    }

    private final Kind kind;
    private final boolean unsure;

    public Problem(Kind kind, String message) {
        this(kind, message, false);
    }

    /** `unsure`: the server may have done it all the same. */
    public Problem(Kind kind, String message, boolean unsure) {
        super(message);
        this.kind = kind;
        this.unsure = unsure;
    }

    public static Problem no(String message) {
        return new Problem(Kind.NO, message);
    }

    public Kind kind() {
        return kind;
    }

    public boolean unsure() {
        return unsure;
    }
}
