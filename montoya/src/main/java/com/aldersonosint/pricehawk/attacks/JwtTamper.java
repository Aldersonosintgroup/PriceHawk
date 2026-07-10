package com.aldersonosint.pricehawk.attacks;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.aldersonosint.pricehawk.engine.DetectionEngine;
import com.google.gson.*;

import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static burp.api.montoya.scanner.audit.issues.AuditIssue.auditIssue;

public class JwtTamper {

    private static final Pattern JWT_RE = Pattern.compile(
        "eyJ[A-Za-z0-9_-]+\\.eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*");

    private static final double[] INJECT_VALUES = {0, -1, 0.01};

    public static List<AuditIssue> test(MontoyaApi api, HttpRequestResponse base, String body, String url) {
        List<AuditIssue> issues = new ArrayList<>();
        HttpRequest request = base.request();

        // Find JWTs in Authorization header and body
        List<String[]> found = new ArrayList<>(); // [location, token]

        Optional<HttpHeader> authHeader = request.headers().stream()
            .filter(h -> h.name().equalsIgnoreCase("Authorization"))
            .findFirst();

        if (authHeader.isPresent()) {
            String val = authHeader.get().value();
            if (val.toLowerCase().startsWith("bearer ")) {
                String token = val.substring(7).trim();
                if (JWT_RE.matcher(token).matches()) {
                    found.add(new String[]{"Authorization", token});
                }
            }
        }

        Matcher m = JWT_RE.matcher(body);
        while (m.find()) found.add(new String[]{"body", m.group()});

        if (found.isEmpty()) return issues;

        // Baseline
        String baselineBody = base.response() != null ? base.response().bodyToString() : "";

        for (String[] entry : found) {
            String location = entry[0];
            String token    = entry[1];

            JsonObject payload = decodePayload(token);
            if (payload == null) continue;

            for (Map.Entry<String, JsonElement> claim : payload.entrySet()) {
                String key = claim.getKey();
                if (DetectionEngine.confidence(key) < 0.5) continue;

                for (double injectVal : INJECT_VALUES) {
                    String tampered = tamperToken(token, key, injectVal);
                    if (tampered == null) continue;

                    try {
                        HttpRequest testReq;
                        if ("Authorization".equals(location)) {
                            testReq = request.withUpdatedHeader("Authorization", "Bearer " + tampered);
                        } else {
                            testReq = request.withBody(body.replace(token, tampered));
                        }

                        HttpRequestResponse testRR = api.http().sendRequest(testReq);
                        if (testRR.response() == null) continue;

                        int status = testRR.response().statusCode();
                        if (status != 401 && status != 403) {
                            String detail = String.format(
                                "JWT claim '%s' (original: %s) tampered to %s with INVALID signature " +
                                "in %s. Server returned %d instead of 401/403. " +
                                "JWT signatures may not be validated. URL: %s",
                                key, claim.getValue(), injectVal, location, status, url);

                            issues.add(auditIssue(
                                "PriceHawk: JWT Claim Tamper [" + key + "]",
                                detail,
                                "Validate JWT signatures server-side on every request. Reject tokens with invalid signatures with 401.",
                                url,
                                AuditIssueSeverity.HIGH,
                                AuditIssueConfidence.TENTATIVE,
                                "JWT tokens containing price-related claims are vulnerable if the server does not validate the signature.",
                                "Use a well-tested JWT library. Always verify the signature before trusting any claim.",
                                AuditIssueSeverity.HIGH,
                                Arrays.asList(base, testRR)));
                            break; // one finding per claim
                        }
                    } catch (Exception e) {
                        api.logging().logToError("JWT tamper: " + e.getMessage());
                    }
                }
            }
        }
        return issues;
    }

    private static JsonObject decodePayload(String token) {
        try {
            String[] parts = token.split("\\.");
            if (parts.length < 2) return null;
            String padded = parts[1];
            int mod = padded.length() % 4;
            if (mod != 0) padded += "====".substring(mod);
            padded = padded.replace('-', '+').replace('_', '/');
            byte[] decoded = Base64.getDecoder().decode(padded);
            return JsonParser.parseString(new String(decoded, StandardCharsets.UTF_8)).getAsJsonObject();
        } catch (Exception e) {
            return null;
        }
    }

    private static String tamperToken(String token, String key, double newValue) {
        try {
            String[] parts   = token.split("\\.");
            JsonObject payload = decodePayload(token);
            if (payload == null || !payload.has(key)) return null;
            payload.addProperty(key, newValue);

            String encoded = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(payload.toString().getBytes(StandardCharsets.UTF_8));
            return parts[0] + "." + encoded + ".TAMPERED_SIG";
        } catch (Exception e) {
            return null;
        }
    }
}
