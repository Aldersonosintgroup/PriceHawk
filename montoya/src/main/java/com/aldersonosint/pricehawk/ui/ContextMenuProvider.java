package com.aldersonosint.pricehawk.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import com.aldersonosint.pricehawk.scanner.PriceHawkScanCheck;

import javax.swing.*;
import java.awt.*;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;

public class ContextMenuProvider implements ContextMenuItemsProvider {

    private final MontoyaApi api;
    private final PriceHawkScanCheck scanner;

    public ContextMenuProvider(MontoyaApi api, ExecutorService pool) {
        this.api     = api;
        this.scanner = new PriceHawkScanCheck(api, pool);
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        List<HttpRequestResponse> selected = event.selectedRequestResponses();
        if (selected == null || selected.isEmpty()) return List.of();

        JMenuItem item = new JMenuItem("PriceHawk: Scan Request");
        item.addActionListener(e -> {
            Thread t = new Thread(() -> {
                for (HttpRequestResponse rr : selected) {
                    try {
                        List<?> issues = scanner.fullScan(rr);
                        for (Object issue : issues) {
                            if (issue instanceof burp.api.montoya.scanner.audit.issues.AuditIssue) {
                                api.siteMap().add((burp.api.montoya.scanner.audit.issues.AuditIssue) issue);
                            }
                        }
                        api.logging().logToOutput("PriceHawk: scanned " +
                            rr.request().url() + " -- " + issues.size() + " issue(s)");
                    } catch (Exception ex) {
                        api.logging().logToError("Context menu scan error: " + ex.getMessage());
                    }
                }
            });
            t.setDaemon(true);
            t.start();
        });

        List<Component> menu = new ArrayList<>();
        menu.add(item);
        return menu;
    }
}
