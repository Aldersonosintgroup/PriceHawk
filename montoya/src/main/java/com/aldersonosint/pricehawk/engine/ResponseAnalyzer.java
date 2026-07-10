package com.aldersonosint.pricehawk.engine;

import java.util.regex.Pattern;

public class ResponseAnalyzer {

    private static final Pattern SUCCESS = Pattern.compile(
        "(order_id|order_number|confirmation|booking_ref|booking_id|transaction_id|" +
        "payment_id|receipt|invoice_id|" +
        "\"success\"\\s*:\\s*true|\"status\"\\s*:\\s*\"(ok|success|completed|paid|confirmed)\"|" +
        "\"paid\"\\s*:\\s*true|\"charged\"\\s*:\\s*true)",
        Pattern.CASE_INSENSITIVE);

    private static final Pattern REJECT = Pattern.compile(
        "(invalid|must be positive|cannot be negative|negative.*not allowed|" +
        "minimum.*price|price.*invalid|validation.*error|rejected|" +
        "cannot be zero|must be greater)",
        Pattern.CASE_INSENSITIVE);

    public static class Finding {
        public final String detail;
        public final String severity;

        Finding(String detail, String severity) {
            this.detail   = detail;
            this.severity = severity;
        }
    }

    public static Finding analyze(
            MutationEngine.TestCase test,
            String paramName,
            String baselineBody,
            String testBody,
            int testStatus,
            String url) {

        if (REJECT.matcher(testBody).find() && !SUCCESS.matcher(testBody).find()) return null;
        if (testStatus == 400 || testStatus == 422) return null;

        boolean testSuccess  = SUCCESS.matcher(testBody).find();
        boolean baseSuccess  = SUCCESS.matcher(baselineBody).find();

        if (testSuccess && !baseSuccess) {
            return new Finding(
                String.format("Test %s (%s): injecting '%s'=%s produced a success response where " +
                    "baseline did not. URL: %s",
                    test.id, test.name, paramName, repr(test.injectedValue), url),
                test.severity
            );
        }

        if (testSuccess) {
            String val = test.injectedValue == null ? "null" : test.injectedValue.toString();
            if (testBody.contains(val) && !baselineBody.contains(val)) {
                return new Finding(
                    String.format("Test %s (%s): injected value %s appeared in success response " +
                        "for param '%s'. Value may have been used server-side. URL: %s",
                        test.id, test.name, repr(test.injectedValue), paramName, url),
                    test.severity
                );
            }
        }

        return null;
    }

    public static boolean isSuccess(String responseBody) {
        return SUCCESS.matcher(responseBody).find();
    }

    public static boolean isRejected(String responseBody, int statusCode) {
        return statusCode == 400 || statusCode == 422 || REJECT.matcher(responseBody).find();
    }

    private static String repr(Object val) {
        return val == null ? "null" : "\"" + val + "\"";
    }
}
