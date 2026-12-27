package com.flawtrail.burp.suite;

import burp.api.montoya.core.Registration;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.requests.MalformedRequestException;
import com.flawtrail.burp.core.App;
import java.util.function.Consumer;

/** Tells the activity log what Burp sends. It only listens while the log is on, and changes nothing. */
final class Traffic implements HttpHandler {
    private final Http burp;
    private final App app;
    private final Consumer<Throwable> tell;
    private Registration listening;

    Traffic(Http burp, App app, Consumer<Throwable> tell) {
        this.burp = burp;
        this.app = app;
        this.tell = tell;
    }

    /** Whenever something changed. */
    synchronized void follow() {
        if (app.isLogging() == (listening != null)) return;
        if (listening == null) {
            listening = burp.registerHttpHandler(this);
        } else {
            listening.deregister();
            listening = null;
        }
    }

    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent request) {
        try {
            app.saw("Burp " + request.toolSource().toolType().toolName(), request.method(), request.url());
        } catch (RuntimeException e) {
            // Requests that are broken on purpose have no address. The request itself always goes on.
            if (!(e instanceof MalformedRequestException)) tell.accept(e);
        }
        return RequestToBeSentAction.continueWith(request);
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived response) {
        return ResponseReceivedAction.continueWith(response);
    }
}
