package com.aldersonosint.pricehawk.scanner;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.ScanCheck;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.aldersonosint.pricehawk.attacks.JwtTamper;
import com.aldersonosint.pricehawk.attacks.MassAssignProbe;
import com.aldersonosint.pricehawk.engine.DetectionEngine;
import com.aldersonosint.pricehawk.engine.DetectionEngine.BodyType;
import com.aldersonosint.pricehawk.engine.DetectionEngine.PriceParam;
import com.aldersonosint.pricehawk.engine.MutationEngine;
import com.aldersonosint.pricehawk.engine.MutationEngine.TestCase;
import com.aldersonosint.pricehawk.engine.ResponseAnalyzer;
import com.aldersonosint.pricehawk.engine.ResponseAnalyzer.Finding;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.regex.Pattern;

import static burp.api.montoya.scanner.AuditResult.auditResult;
import static burp.api.montoya.scanner.audit.issues.AuditIssue.auditIssue;

public class PriceHawkScanCheck implements ScanCheck {

    private static final String BACKGROUND =
        "Price manipulation vulnerabilities occur when a server trusts client-supplied " +
        "monetary values without server-side validation. An attacker can modify price, " +
        "amount, quantity, discount, or currency fields to obtain goods or services at " +
        "a reduced or zero cost. Exploited in airline, ticketing, and e-commerce bug bounties.";

    private static final String REMEDIATION =
        "Always recalculate monetary values server-side using authoritative price data. " +
        "Never trust client-supplied price, amount, discount, or currency values. " +
        "Reject negative, zero, or out-of-range values with 400/422 and log the attempt.";

    private static final Pattern CURRENCY_PARAM = Pattern.compile(
        "(currency|curr|iso)", Pattern.CASE_INSENSITIVE);

    private final MontoyaApi api;
    private final ExecutorService pool;

    public PriceHawkScanCheck(MontoyaApi api, ExecutorService pool) {
        this.api  = api;
        this.pool = pool;
    }

    @Override
    public AuditResult activeAudit(HttpRequestResponse base, AuditInsertionPoint insertionPoint) {
        String pointName = insertionPoint.name();
        if (DetectionEngine.confidence(pointName) < 0.5) return auditResult(Collections.emptyList());

        List<AuditIssue> issues = new ArrayList<>();
        String url = base.request().url();

        for (TestCase tc : MutationEngine.STANDARD) {
            try {
                String payloadStr = tc.injectedValue == null ? "null" : String.valueOf(tc.injectedValue);
                byte[] payload = api.utilities().byteUtils().convertFromString(payloadStr);
                HttpRequest testReq = insertionPoint.buildHttpRequestWithPayload(
                    ByteArray.byteArray(payload));
                HttpRequestResponse testRR = api.http().sendRequest(testReq);
                String testBody = testRR.response() != null ? testRR.response().bodyToString() : "";
                String baseline = base.response() != null ? base.response().bodyToString() : "";
                int status = testRR.response() != null ? testRR.response().statusCode() : 0;

                Finding f = ResponseAnalyzer.analyze(tc, pointName, baseline, testBody, status, url);
                if (f != null) {
                    issues.add(buildIssue("PriceHawk: " + tc.name + " [" + pointName + "]",
                        f.detail, f.severity, url, base, testRR));
                }
            } catch (Exception e) {
                api.logging().logToError("ActiveScan " + tc.id + ": " + e.getMessage());
            }
        }
        return auditResult(issues);
    }

    @Override
    public AuditResult passiveAudit(HttpRequestResponse base) {
        // Passive scanning is handled by BChecks; this is intentionally empty
        return auditResult(Collections.emptyList());
    }

    @Override
    public ConsolidationAction consolidateIssues(AuditIssue newIssue, AuditIssue existingIssue) {
        return ConsolidationAction.KEEP_BOTH;
    }

    public List<AuditIssue> fullScan(HttpRequestResponse base) {
        List<AuditIssue> issues = new ArrayList<>();
        HttpRequest request = base.request();
        String body        = request.bodyToString();
        String url         = request.url();
        String contentType = getHeader(request, "Content-Type");

        if (body == null || body.isEmpty()) return issues;

        BodyType bodyType = DetectionEngine.detectBodyType(contentType, body);
        List<PriceParam> params = DetectionEngine.findParams(body, bodyType);

        api.logging().logToOutput("PriceHawk scanning: " + url + " [" + params.size() + " params]");

        // Baseline
        String baselineBody = base.response() != null ? base.response().bodyToString() : "";

        // Standard + currency tests
        for (PriceParam param : params) {
            for (TestCase tc : MutationEngine.testsFor(param)) {
                try {
                    String mutated = MutationEngine.mutate(body, param, tc.injectedValue);
                    if (mutated.equals(body)) continue;

                    HttpRequest testReq = request.withBody(mutated);
                    HttpRequestResponse testRR = api.http().sendRequest(testReq);
                    String testBody = testRR.response() != null ? testRR.response().bodyToString() : "";
                    int status = testRR.response() != null ? testRR.response().statusCode() : 0;

                    Finding f = ResponseAnalyzer.analyze(tc, param.name, baselineBody, testBody, status, url);
                    if (f != null) {
                        issues.add(buildIssue("PriceHawk: " + tc.name + " [" + param.name + "]",
                            f.detail, f.severity, url, base, testRR));
                        api.logging().logToOutput("[" + f.severity.toUpperCase() + "] " + tc.id + " on " + param.name);
                    }
                } catch (Exception e) {
                    api.logging().logToError(tc.id + ": " + e.getMessage());
                }
            }

            // Currency swaps
            if (CURRENCY_PARAM.matcher(param.name).find()) {
                for (String[] swap : MutationEngine.CURRENCY_SWAPS) {
                    try {
                        String mutated = MutationEngine.mutateCurrency(body, param, swap[0]);
                        if (mutated.equals(body)) continue;
                        HttpRequestResponse testRR = api.http().sendRequest(request.withBody(mutated));
                        String testBody = testRR.response() != null ? testRR.response().bodyToString() : "";
                        int status = testRR.response() != null ? testRR.response().statusCode() : 0;

                        if (status == 200 && ResponseAnalyzer.isSuccess(testBody)) {
                            issues.add(buildIssue(
                                "PriceHawk: Currency Confusion [" + param.value + "->" + swap[0] + "]",
                                "Currency '" + param.value + "' swapped to '" + swap[0] + "' (" + swap[1] + "). " +
                                "Server returned success. If numeric amount unchanged, charge is dramatically lower. URL: " + url,
                                "High", url, base, testRR));
                        }
                    } catch (Exception e) {
                        api.logging().logToError("Currency " + swap[0] + ": " + e.getMessage());
                    }
                }
            }
        }

        // JWT tamper
        issues.addAll(JwtTamper.test(api, base, body, url));

        // Mass assignment
        if (bodyType == BodyType.JSON || bodyType == BodyType.GRAPHQL) {
            Optional<AuditIssue> massIssue = MassAssignProbe.test(api, base, body, url);
            massIssue.ifPresent(issues::add);
        }

        api.logging().logToOutput("Scan complete -- " + issues.size() + " issue(s)");
        return issues;
    }

    public AuditIssue buildIssue(String name, String detail, String severityStr,
                                  String url, HttpRequestResponse... rrs) {
        AuditIssueSeverity sev = toSeverity(severityStr);
        List<HttpRequestResponse> rrList = new ArrayList<>();
        for (HttpRequestResponse rr : rrs) if (rr != null) rrList.add(rr);

        return auditIssue(name, detail, REMEDIATION, url,
            sev, AuditIssueConfidence.TENTATIVE, BACKGROUND, REMEDIATION, sev, rrList);
    }

    private AuditIssueSeverity toSeverity(String s) {
        if (s == null) return AuditIssueSeverity.MEDIUM;
        switch (s.toLowerCase()) {
            case "critical": case "high": return AuditIssueSeverity.HIGH;
            case "medium":               return AuditIssueSeverity.MEDIUM;
            case "low":                  return AuditIssueSeverity.LOW;
            default:                     return AuditIssueSeverity.INFORMATION;
        }
    }

    private String getHeader(HttpRequest req, String name) {
        return req.headers().stream()
            .filter(h -> h.name().equalsIgnoreCase(name))
            .map(h -> h.value())
            .findFirst()
            .orElse("");
    }
}
