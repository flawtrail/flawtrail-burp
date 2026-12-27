package com.flawtrail.burp.suite;

import burp.api.montoya.core.Range;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.ui.contextmenu.AuditIssueContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse;
import com.flawtrail.burp.proof.Exchange;
import com.flawtrail.burp.ui.Dialogs;
import java.awt.Component;
import java.util.List;
import java.util.Optional;
import java.util.function.Supplier;
import javax.swing.JMenuItem;

/** Send to Flawtrail, wherever Burp shows a request or an issue. */
final class Menu implements ContextMenuItemsProvider {
    private static final String NAME = "Send to Flawtrail";
    private final Dialogs dialogs;

    Menu(Dialogs dialogs) {
        this.dialogs = dialogs;
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        Optional<MessageEditorHttpRequestResponse> editor = event.messageEditorRequestResponse();
        List<HttpRequestResponse> chosen = event.selectedRequestResponses();
        if (editor.isPresent() && editor.get().requestResponse() != null) return item(() -> inEditor(editor.get()));
        return chosen.isEmpty() ? List.of() : item(() -> Reading.exchanges(chosen));
    }

    @Override
    public List<Component> provideMenuItems(AuditIssueContextMenuEvent event) {
        List<AuditIssue> chosen = event.selectedIssues();
        if (chosen.isEmpty()) return List.of();
        JMenuItem item = new JMenuItem(NAME);
        item.addActionListener(e -> dialogs.issues(() -> chosen.stream().map(Reading::issue).toList()));
        return List.of(item);
    }

    private List<Component> item(Supplier<List<Exchange>> read) {
        JMenuItem item = new JMenuItem(NAME);
        item.addActionListener(e -> dialogs.requests(read));
        return List.of(item);
    }

    private static List<Exchange> inEditor(MessageEditorHttpRequestResponse editor) {
        Range selected = editor.selectionOffsets().orElse(null);
        boolean response = editor.selectionContext() == MessageEditorHttpRequestResponse.SelectionContext.RESPONSE;
        return Reading.exchange(editor.requestResponse(), response ? null : selected, response ? selected : null).stream().toList();
    }
}
