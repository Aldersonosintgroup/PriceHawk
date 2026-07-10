package com.aldersonosint.pricehawk.engine;

import com.google.gson.*;

import java.util.*;

public class MutationEngine {

    public static class TestCase {
        public final String id;
        public final String name;
        public final String severity;
        public final Object injectedValue;
        public final String category;

        public TestCase(String id, String name, String severity, Object injectedValue, String category) {
            this.id            = id;
            this.name          = name;
            this.severity      = severity;
            this.injectedValue = injectedValue;
            this.category      = category;
        }
    }

    public static final List<TestCase> STANDARD = Arrays.asList(
        new TestCase("NEG-001",  "Negative value",         "High",     -1,          "negative_value"),
        new TestCase("NEG-002",  "Negative fraction",      "High",     -0.01,       "negative_value"),
        new TestCase("ZERO-001", "Zero value",             "Critical",  0,           "zero_value"),
        new TestCase("ZERO-002", "Near-zero (0.001)",      "High",     0.001,       "zero_value"),
        new TestCase("OVF-001",  "Integer overflow 2^31",  "High",     2147483648L, "overflow"),
        new TestCase("TYPE-001", "String type confusion",  "Medium",   "free",      "type_confusion"),
        new TestCase("TYPE-002", "Null injection",         "Medium",   null,        "type_confusion"),
        new TestCase("TYPE-003", "Boolean false",          "Medium",   false,       "type_confusion")
    );

    public static final List<TestCase> COUPON = Arrays.asList(
        new TestCase("CPN-001", "Negative discount -100",    "High", -100,    "coupon_abuse"),
        new TestCase("CPN-002", "Overflow discount 9999999", "High", 9999999, "coupon_abuse"),
        new TestCase("CPN-003", "100% discount",             "High", 100,     "coupon_abuse")
    );

    public static final List<TestCase> QUANTITY = Arrays.asList(
        new TestCase("QTY-001", "Negative quantity",    "High",   -1,     "quantity_manipulation"),
        new TestCase("QTY-002", "Zero quantity",        "Medium",  0,     "quantity_manipulation"),
        new TestCase("QTY-003", "Fractional quantity",  "Medium",  0.0001,"quantity_manipulation")
    );

    public static final String[][] CURRENCY_SWAPS = {
        {"JPY", "~150x cheaper than USD"},
        {"VND", "~25000x cheaper than USD"},
        {"IDR", "~16000x cheaper than USD"},
        {"XTS", "ISO 4217 test currency"},
    };

    public static List<TestCase> testsFor(DetectionEngine.PriceParam param) {
        String n = param.name.toLowerCase();
        List<TestCase> tests = new ArrayList<>(STANDARD);
        if (n.matches(".*(discount|coupon|promo|rebate).*")) tests.addAll(COUPON);
        if (n.matches(".*(qty|quantity|count|units).*"))     tests.addAll(QUANTITY);
        return tests;
    }

    public static String mutate(String body, DetectionEngine.PriceParam param, Object newValue) {
        switch (param.location) {
            case JSON:    return mutateJson(body, param.path, newValue);
            case GRAPHQL: return mutateGraphQL(body, param.path, newValue);
            case FORM:    return mutateForm(body, param.name, newValue);
            default:      return body;
        }
    }

    public static String mutateCurrency(String body, DetectionEngine.PriceParam param, String code) {
        return mutate(body, param, code);
    }

    private static String mutateJson(String body, String path, Object newValue) {
        try {
            JsonElement root = JsonParser.parseString(body);
            setAtPath(root, path.split("\\."), 0, newValue);
            return new GsonBuilder().serializeNulls().create().toJson(root);
        } catch (Exception e) {
            // Fallback: regex substitution for simple top-level keys
            String key = path.contains(".") ? path.substring(path.lastIndexOf('.') + 1) : path;
            String replacement = toJsonValue(newValue);
            return body.replaceFirst(
                "(\"" + java.util.regex.Pattern.quote(key) + "\"\\s*:\\s*)[^,}\\]]+",
                "$1" + replacement
            );
        }
    }

    private static void setAtPath(JsonElement el, String[] parts, int idx, Object value) {
        if (idx >= parts.length) return;
        String part = parts[idx];
        if (part.isEmpty()) return;

        if (el.isJsonObject()) {
            JsonObject obj = el.getAsJsonObject();
            if (idx == parts.length - 1) {
                obj.add(part, toJsonElement(value));
            } else if (obj.has(part)) {
                setAtPath(obj.get(part), parts, idx + 1, value);
            }
        }
    }

    private static String mutateGraphQL(String body, String path, Object newValue) {
        // path is like "variables.price" -- modify the variables JSON object
        try {
            JsonObject root = JsonParser.parseString(body).getAsJsonObject();
            String[] parts = path.split("\\.");
            // parts[0] == "variables", rest is the path within variables
            JsonElement cur = root;
            for (int i = 0; i < parts.length - 1; i++) {
                cur = cur.getAsJsonObject().get(parts[i]);
            }
            cur.getAsJsonObject().add(parts[parts.length - 1], toJsonElement(newValue));
            return new GsonBuilder().serializeNulls().create().toJson(root);
        } catch (Exception e) {
            return body;
        }
    }

    private static String mutateForm(String body, String name, Object newValue) {
        try {
            StringBuilder sb = new StringBuilder();
            String[] pairs = body.split("&");
            for (int i = 0; i < pairs.length; i++) {
                if (i > 0) sb.append("&");
                int eq = pairs[i].indexOf('=');
                if (eq > 0 && pairs[i].substring(0, eq).equals(name)) {
                    sb.append(name).append("=")
                      .append(java.net.URLEncoder.encode(String.valueOf(newValue), "UTF-8"));
                } else {
                    sb.append(pairs[i]);
                }
            }
            return sb.toString();
        } catch (Exception e) {
            return body;
        }
    }

    private static JsonElement toJsonElement(Object value) {
        if (value == null)               return JsonNull.INSTANCE;
        if (value instanceof Boolean)    return new JsonPrimitive((Boolean) value);
        if (value instanceof Number)     return new JsonPrimitive((Number) value);
        return new JsonPrimitive(String.valueOf(value));
    }

    private static String toJsonValue(Object value) {
        if (value == null)            return "null";
        if (value instanceof Boolean) return value.toString();
        if (value instanceof Number)  return value.toString();
        return "\"" + value + "\"";
    }

    public static String injectMassAssignFields(String body) {
        String[] fields = {
            "total_override","admin_price","price_override","is_free",
            "bypass_payment","discount_override","staff_discount",
            "internal_price","base_cost","net_price","custom_price",
            "promo_price","admin_discount","unlocked_price","override_amount"
        };
        try {
            JsonObject root = JsonParser.parseString(body).getAsJsonObject();
            for (String f : fields) {
                if (f.equals("is_free") || f.equals("bypass_payment") || f.equals("staff_discount")) {
                    root.addProperty(f, true);
                } else if (f.contains("discount") || f.contains("amount") || f.contains("percent")) {
                    root.addProperty(f, 100);
                } else {
                    root.addProperty(f, 0);
                }
            }
            return new Gson().toJson(root);
        } catch (Exception e) {
            return null;
        }
    }
}
