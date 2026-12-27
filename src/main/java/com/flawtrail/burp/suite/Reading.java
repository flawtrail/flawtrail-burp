package com.flawtrail.burp.suite;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.Marker;
import burp.api.montoya.core.Range;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueDefinition;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.flawtrail.burp.findings.ScannerIssue;
import com.flawtrail.burp.findings.Severity;
import com.flawtrail.burp.proof.Cut;
import com.flawtrail.burp.proof.Exchange;
import com.flawtrail.burp.proof.HttpText;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/** Takes requests and issues out of Burp. Not on the thread of the window: Burp may read them from its project file. */
final class Reading {
    private Reading() {}

    /** `inRequest` and `inResponse` are what somebody selected, on top of what Burp marked. */
    static Optional<Exchange> exchange(HttpRequestResponse both, Range inRequest, Range inResponse) {
        HttpRequest request = both.request();
        if (request == null || request.toByteArray().length() == 0) return Optional.empty();
        HttpResponse response = both.response();
        ByteArray asked = request.toByteArray();
        ByteArray said = response == null ? null : response.toByteArray();
        return Optional.of(new Exchange(
            method(request),
            url(request),
            response == null || said.length() == 0 ? 0 : response.statusCode(),
            text(asked, request.bodyOffset()),
            said == null || said.length() == 0 ? HttpText.NONE : text(said, response.bodyOffset()),
            places(asked, request.bodyOffset(), both.requestMarkers(), inRequest),
            said == null || said.length() == 0 ? List.of() : places(said, response.bodyOffset(), both.responseMarkers(), inResponse)));
    }

    static List<Exchange> exchanges(List<HttpRequestResponse> all) {
        return all.stream().map(b -> exchange(b, null, null)).flatMap(Optional::stream).toList();
    }

    private static byte[] start(ByteArray all) {
        return (all.length() > HttpText.READ ? all.subArray(0, HttpText.READ) : all).getBytes();
    }

    private static HttpText text(ByteArray all, int bodyAt) {
        return HttpText.of(start(all), bodyAt, all.length());
    }

    private static List<Cut.Place> places(ByteArray all, int bodyAt, List<Marker> marked, Range selected) {
        List<Range> ranges = new ArrayList<>();
        if (selected != null) ranges.add(selected);
        if (marked != null) marked.forEach(m -> ranges.add(m.range()));
        if (ranges.isEmpty()) return List.of();
        byte[] bytes = start(all);
        List<Cut.Place> places = new ArrayList<>();
        for (Range r : ranges) {
            // What is in the head is always sent.
            if (r.endIndexExclusive() <= bodyAt || r.startIndexInclusive() >= bytes.length) continue;
            places.add(new Cut.Place(HttpText.inText(bytes, bodyAt, r.startIndexInclusive()), HttpText.inText(bytes, bodyAt, r.endIndexExclusive())));
        }
        return places;
    }

    /** What was sent on purpose may not be HTTP at all, and Burp throws then. */
    private static String url(HttpRequest request) {
        try {
            return request.url();
        } catch (RuntimeException e) {
            return request.httpService() == null ? "" : request.httpService().toString();
        }
    }

    private static String method(HttpRequest request) {
        try {
            return request.method();
        } catch (RuntimeException e) {
            return "";
        }
    }

    static ScannerIssue.Raw issue(AuditIssue i) {
        AuditIssueDefinition d = i.definition();
        return new ScannerIssue.Raw(
            d == null ? 0 : d.typeIndex(),
            i.name(),
            severity(i.severity()),
            i.severity() == AuditIssueSeverity.FALSE_POSITIVE,
            confidence(i.confidence()),
            i.baseUrl(),
            d == null ? "" : d.background(),
            i.detail(),
            d == null ? "" : d.remediation(),
            i.remediation(),
            exchanges(i.requestResponses()));
    }

    private static Severity severity(AuditIssueSeverity s) {
        return switch (s) {
            case HIGH -> Severity.HIGH;
            case MEDIUM -> Severity.MEDIUM;
            case LOW -> Severity.LOW;
            default -> Severity.INFO;
        };
    }

    private static String confidence(AuditIssueConfidence c) {
        return switch (c) {
            case CERTAIN -> "Certain";
            case FIRM -> "Firm";
            default -> "Tentative";
        };
    }
}
