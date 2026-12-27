package com.flawtrail.burp.api;

/** Who Burp works for. `personId` is empty for a connection that says nothing of a person. */
public record Me(String personId, String name, boolean canWrite, boolean inMyName) {}
