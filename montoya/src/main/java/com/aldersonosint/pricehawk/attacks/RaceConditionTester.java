package com.aldersonosint.pricehawk.attacks;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.aldersonosint.pricehawk.engine.ResponseAnalyzer;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.*;

public class RaceConditionTester {

    public static class Result {
        public final int thread;
        public final int status;
        public final long ms;
        public final boolean success;
        public final String excerpt;
        public final String error;

        Result(int thread, int status, long ms, boolean success, String excerpt, String error) {
            this.thread  = thread;
            this.status  = status;
            this.ms      = ms;
            this.success = success;
            this.excerpt = excerpt;
            this.error   = error;
        }
    }

    public static class Summary {
        public final int total;
        public final int succeeded;
        public final int errors;
        public final long avgMs;
        public final String verdict;
        public final String detail;

        Summary(int total, int succeeded, int errors, long avgMs, String verdict, String detail) {
            this.total     = total;
            this.succeeded = succeeded;
            this.errors    = errors;
            this.avgMs     = avgMs;
            this.verdict   = verdict;
            this.detail    = detail;
        }
    }

    private final MontoyaApi api;

    public RaceConditionTester(MontoyaApi api) {
        this.api = api;
    }

    public List<Result> fire(HttpRequest request, int numThreads) {
        List<Result> results = new CopyOnWriteArrayList<>();
        CountDownLatch startGun = new CountDownLatch(1);
        CountDownLatch done     = new CountDownLatch(numThreads);

        for (int i = 1; i <= numThreads; i++) {
            final int threadId = i;
            Thread t = new Thread(() -> {
                try {
                    startGun.await(); // Hold until all threads ready
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    done.countDown();
                    return;
                }
                long t0 = System.currentTimeMillis();
                try {
                    HttpRequestResponse rr = api.http().sendRequest(request);
                    long elapsed = System.currentTimeMillis() - t0;
                    if (rr.response() != null) {
                        int status   = rr.response().statusCode();
                        String body  = rr.response().bodyToString();
                        boolean succ = ResponseAnalyzer.isSuccess(body);
                        String excerpt = body.length() > 120 ? body.substring(0, 120) : body;
                        results.add(new Result(threadId, status, elapsed, succ, excerpt.replace("\n", " "), null));
                    } else {
                        results.add(new Result(threadId, 0, elapsed, false, "", "No response"));
                    }
                } catch (Exception e) {
                    long elapsed = System.currentTimeMillis() - t0;
                    results.add(new Result(threadId, -1, elapsed, false, "", e.getMessage()));
                } finally {
                    done.countDown();
                }
            });
            t.setDaemon(true);
            t.start();
        }

        startGun.countDown(); // Release all threads simultaneously

        try {
            done.await(30, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }

        results.sort((a, b) -> Integer.compare(a.thread, b.thread));
        return results;
    }

    public static Summary summarize(List<Result> results) {
        int total     = results.size();
        int succeeded = (int) results.stream().filter(r -> r.success).count();
        int errors    = (int) results.stream().filter(r -> r.status < 0).count();
        long avgMs    = total > 0 ? results.stream().mapToLong(r -> r.ms).sum() / total : 0;

        String verdict, detail;
        if (succeeded > 1) {
            verdict = "LIKELY RACE CONDITION";
            detail  = succeeded + " out of " + total + " concurrent requests returned a success indicator. " +
                "The endpoint may not be properly synchronized. Verify manually: did multiple " +
                "orders/redemptions complete for the same resource?";
        } else if (succeeded == 1) {
            verdict = "SINGLE SUCCESS (normal)";
            detail  = "Only 1 of " + total + " concurrent requests succeeded -- single-use resource " +
                "was properly locked. Try more threads or a different timing window.";
        } else {
            verdict = "NO SUCCESS DETECTED";
            detail  = "0 of " + total + " requests returned a success indicator. The endpoint may " +
                "require real payment data, or the success pattern was not found in the response.";
        }

        return new Summary(total, succeeded, errors, avgMs, verdict, detail);
    }
}
