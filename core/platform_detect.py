# -*- coding: utf-8 -*-
"""
Platform fingerprinting -- detect payment processor and e-commerce platform
from response headers, body content, and URL patterns.
Enables platform-specific test cases.
"""

import re

SIGNATURES = {
    "stripe": [
        "stripe.com", "stripe-js", "pk_live_", "pk_test_",
        "payment_intent", "stripe_publishable_key", "Stripe("
    ],
    "shopify": [
        "myshopify.com", "cdn.shopify.com", "Shopify.checkout",
        "shopify_pay", "/checkouts/", "shopify-section"
    ],
    "woocommerce": [
        "woocommerce", "wc-ajax", "wc_add_to_cart_nonce",
        "WooCommerce", "wc_cart_hash"
    ],
    "braintree": [
        "braintreegateway.com", "braintree-web", "braintree.client"
    ],
    "paypal": [
        "paypal.com/sdk", "paypalobjects.com", "PAYPAL.apps"
    ],
    "square": [
        "squareup.com", "square.com/payments", "SqPaymentForm"
    ],
    "ticketbud": [
        "ticketbud.com", "ticketbud-api"
    ],
    "eventbrite": [
        "eventbrite.com", "evbuc.com", "eventbrite-sdk"
    ],
    "ticketmaster": [
        "ticketmaster.com", "livenation.com", "tmapi"
    ],
    "adyen": [
        "adyen.com", "checkoutshopper", "adyen-web"
    ],
}

# Platform-specific extra test cases on top of the standard set
PLATFORM_EXTRA_TESTS = {
    "stripe": [
        ("STR-001", "Stripe amount integer manipulation",
         "High", "amount field in Stripe uses cents -- test amount=1 (0.01 USD)",
         "amount", 1),
        ("STR-002", "Stripe currency downgrade",
         "High", "Switch to lowest-value currency Stripe supports",
         "currency", "XOF"),
        ("STR-003", "Stripe metadata price injection",
         "Medium", "Inject price into Stripe metadata field",
         "metadata.price", 0),
    ],
    "shopify": [
        ("SHP-001", "Shopify line item price override",
         "High", "Shopify cart line items accept price override in some configs",
         "line_items[0][price]", 0),
        ("SHP-002", "Shopify discount code stacking",
         "Medium", "Test applying discount codes multiple times",
         "discount_codes", []),
    ],
    "ticketbud": [
        ("TKB-001", "Ticketbud ticket price override",
         "High", "Ticketbud API may accept ticket price in registration payload",
         "ticket_price", 0),
        ("TKB-002", "Ticketbud quantity-price manipulation",
         "High", "Negative ticket quantity producing negative total",
         "quantity", -1),
        ("TKB-003", "Ticketbud promo code overflow",
         "High", "Overflow promo discount beyond ticket price",
         "promo_amount", 9999999),
    ],
}


def detect(url, response_headers, response_body):
    """
    Return list of detected platform names.
    url: target URL string
    response_headers: dict of response headers
    response_body: response body string
    """
    detected = []
    combined = url + " " + " ".join(response_headers.values()) + " " + response_body

    for platform, sigs in SIGNATURES.items():
        for sig in sigs:
            if sig.lower() in combined.lower():
                detected.append(platform)
                break

    return list(set(detected))


def get_extra_tests(platforms):
    """Return platform-specific test cases for detected platforms."""
    extra = []
    for p in platforms:
        extra.extend(PLATFORM_EXTRA_TESTS.get(p, []))
    return extra


def platform_label(platforms):
    if not platforms:
        return "Unknown"
    return ", ".join(p.capitalize() for p in platforms)
