package com.aldersonosint.pricehawk;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import com.aldersonosint.pricehawk.scanner.PriceHawkScanCheck;
import com.aldersonosint.pricehawk.ui.ContextMenuProvider;
import com.aldersonosint.pricehawk.ui.PriceHawkTab;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

public class PriceHawkExtension implements BurpExtension {

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("PriceHawk - Price Manipulation Scanner");

        ExecutorService pool = Executors.newFixedThreadPool(12);

        api.scanner().registerScanCheck(new PriceHawkScanCheck(api, pool));
        api.userInterface().registerContextMenuItemsProvider(new ContextMenuProvider(api, pool));

        PriceHawkTab tab = new PriceHawkTab(api, pool);
        api.userInterface().registerSuiteTab(tab.caption(), tab.uiComponent());

        api.extension().registerUnloadingHandler(() -> {
            pool.shutdown();
            try {
                if (!pool.awaitTermination(5, TimeUnit.SECONDS)) {
                    pool.shutdownNow();
                }
            } catch (InterruptedException e) {
                pool.shutdownNow();
                Thread.currentThread().interrupt();
            }
            api.logging().logToOutput("PriceHawk unloaded cleanly.");
        });

        api.logging().logToOutput("=".repeat(60));
        api.logging().logToOutput("PriceHawk v2.0 -- Alderson OSINT Group LLC | CAGE 14AE3");
        api.logging().logToOutput("Race Conditions | GraphQL | JWT Tamper | Mass Assignment");
        api.logging().logToOutput("Tab: click PriceHawk in the Burp top menu bar");
        api.logging().logToOutput("Right-click any request -> PriceHawk: Scan Request");
        api.logging().logToOutput("=".repeat(60));
    }
}
