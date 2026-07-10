package com.aldersonosint.pricehawk.engine;

import com.google.gson.*;

import java.util.*;
import java.util.regex.Pattern;

public class DetectionEngine {

    public enum BodyType { JSON, FORM, GRAPHQL, UNKNOWN }

    public static class PriceParam {
        public final String name;
        public final String value;
        public final String path;
        public final double confidence;
        public final BodyType location;

        public PriceParam(String name, String value, String path, double confidence, BodyType location) {
            this.name       = name;
            this.value      = value;
            this.path       = path;
            this.confidence = confidence;
            this.location   = location;
        }
    }

    private static final Pattern HIGH = Pattern.compile(
        "^(price|unit_price|base_price|final_price|sale_price|amount|total|subtotal|" +
        "grand_total|order_total|charge|payment_amount|cost|fee|rate)$",
        Pattern.CASE_INSENSITIVE);

    private static final Pattern MED = Pattern.compile(
        "(price|amount|total|cost|fee|charge|payment|discount|coupon|promo|" +
        "rebate|credit|refund|shipping|tax|vat|gst|surcharge|currency)",
        Pattern.CASE_INSENSITIVE);

    private static final Pattern LOW = Pattern.compile(
        "(qty|quantity|count|units|num)", Pattern.CASE_INSENSITIVE);

    public static double confidence(String name) {
        if (HIGH.matcher(name).matches()) return 1.0;
        if (MED.matcher(name).find())     return 0.7;
        if (LOW.matcher(name).find())     return 0.5;
        return 0.0;
    }

    public static BodyType detectBodyType(String contentType, String body) {
        String ct = contentType == null ? "" : contentType.toLowerCase();
        if (ct.contains("graphql"))   return BodyType.GRAPHQL;
        if (ct.contains("json")) {
            if (isGraphQL(body)) return BodyType.GRAPHQL;
            return BodyType.JSON;
        }
        if (ct.contains("urlencoded")) return BodyType.FORM;
        if (body != null && body.trim().startsWith("{")) {
            if (isGraphQL(body)) return BodyType.GRAPHQL;
            return BodyType.JSON;
        }
        return BodyType.UNKNOWN;
    }

    private static boolean isGraphQL(String body) {
        return body != null && (body.contains("\"query\"") || body.contains("\"mutation\""));
    }

    public static List<PriceParam> findParams(String body, BodyType type) {
        if (body == null || body.isEmpty()) return Collections.emptyList();
        switch (type) {
            case JSON:    return findJsonParams(body, "");
            case GRAPHQL: return findGraphQLParams(body);
            case FORM:    return findFormParams(body);
            default:      return Collections.emptyList();
        }
    }

    private static List<PriceParam> findJsonParams(String body, String pathPrefix) {
        List<PriceParam> results = new ArrayList<>();
        try {
            JsonElement root = JsonParser.parseString(body);
            walkJson(root, pathPrefix, results, BodyType.JSON);
        } catch (JsonSyntaxException ignored) {}
        return results;
    }

    private static void walkJson(JsonElement el, String path, List<PriceParam> out, BodyType bodyType) {
        if (el.isJsonObject()) {
            for (Map.Entry<String, JsonElement> entry : el.getAsJsonObject().entrySet()) {
                String key  = entry.getKey();
                String full = path.isEmpty() ? key : path + "." + key;
                double conf = confidence(key);
                JsonElement val = entry.getValue();
                if (conf >= 0.5 && (val.isJsonPrimitive())) {
                    out.add(new PriceParam(key, val.getAsString(), full, conf, bodyType));
                }
                walkJson(val, full, out, bodyType);
            }
        } else if (el.isJsonArray()) {
            JsonArray arr = el.getAsJsonArray();
            for (int i = 0; i < arr.size(); i++) {
                walkJson(arr.get(i), path + "[" + i + "]", out, bodyType);
            }
        }
    }

    private static List<PriceParam> findGraphQLParams(String body) {
        List<PriceParam> results = new ArrayList<>();
        try {
            JsonObject root = JsonParser.parseString(body).getAsJsonObject();
            if (!root.has("variables")) return results;
            JsonElement vars = root.get("variables");
            if (!vars.isJsonObject()) return results;
            walkJson(vars, "variables", results, BodyType.GRAPHQL);
        } catch (Exception ignored) {}
        return results;
    }

    private static List<PriceParam> findFormParams(String body) {
        List<PriceParam> results = new ArrayList<>();
        try {
            String decoded = java.net.URLDecoder.decode(body, "UTF-8");
            for (String pair : decoded.split("&")) {
                int eq = pair.indexOf('=');
                if (eq > 0) {
                    String key = pair.substring(0, eq);
                    String val = pair.substring(eq + 1);
                    double conf = confidence(key);
                    if (conf >= 0.5) {
                        results.add(new PriceParam(key, val, key, conf, BodyType.FORM));
                    }
                }
            }
        } catch (Exception ignored) {}
        return results;
    }
}
