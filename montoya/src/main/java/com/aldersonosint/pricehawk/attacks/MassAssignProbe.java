package com.aldersonosint.pricehawk.attacks;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.aldersonosint.pricehawk.engine.MutationEngine;
import com.aldersonosint.pricehawk.engine.ResponseAnalyzer;

import java.util.Arrays;
import java.util.List;
import java.util.Optional;

import static burp.api.montoya.scanner.audit.issues.AuditIssue.auditIssue;

public class MassAssignProbe {

    private static final String[] PROBE_FIELDS = {
        "total_override","admin_price","price_override","is_free",
        "bypass_payment","discount_override","staff_discount",
        "internal_price","base_cost","net_price","custom_price",
        "promo_price","admin_discount","unlocked_price","override_amount"
    };

    public static Optional<AuditIssue> test(MontoyaApi api, HttpRequestResponse base,
                                             String body, String url) {
        String probed = MutationEngine.injectMassAssignFields(body);
        if (probed == null) return Optional.empty();

        try {
            HttpRequest testReq = base.request().withBody(probed);
            HttpRequestResponse testRR = api.http().sendRequest(testReq);
            if (testRR.response() == null) return Optional.empty();

            int status = testRR.response().statusCode();
            String testBody = testRR.response().bodyToString();
            String baselineBody = base.response() != null ? base.response().bodyToString() : "";

            boolean rejected = ResponseAnalyzer.isRejected(testBody, status);
            boolean succeeded = ResponseAnalyzer.isSuccess(testBody) || status == 200;

            if (!rejected && succeeded) {
                String detail = String.format(
                    "Mass assignment probe: injected %d override fields (%s, ...) into the request body. " +
                    "Server returned %d without rejecting the extra fields. " +
                    "If any override field was honoured, the order total may have been reduced to zero. " +
                    "Manually verify by checking the order total in the response. URL: %s",
                    PROBE_FIELDS.length,
                    String.join(", ", Arrays.copyOf(PROBE_FIELDS, 5)),
                    status, url);

                return Optional.of(auditIssue(
                    "PriceHawk: Mass Assignment Price Override",
                    detail,
                    "Only accept documented, whitelisted fields in API requests. Use an explicit allowlist on the server; never bind arbitrary request fields to model properties.",
                    url,
                    AuditIssueSeverity.HIGH,
                    AuditIssueConfidence.TENTATIVE,
                    "Mass assignment vulnerabilities occur when a server blindly binds request parameters to data model fields, allowing attackers to set fields that should not be user-controlled.",
                    "Implement strict input validation with field allowlists. Never use automatic model binding with untrusted input.",
                    AuditIssueSeverity.HIGH,
                    List.of(base, testRR)));
            }
        } catch (Exception e) {
            api.logging().logToError("Mass assign: " + e.getMessage());
        }
        return Optional.empty();
    }
}
