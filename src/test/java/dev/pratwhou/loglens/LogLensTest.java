package dev.pratwhou.loglens;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.zip.GZIPOutputStream;

public final class LogLensTest {
    private static int passed = 0;

    public static void main(String[] args) throws Exception {
        testNdjsonParsing();
        testLogfmtParsing();
        testSlf4jWithMultilineStacktrace();
        testNormalization();
        testLatencyPercentiles();
        testSummaryReportAndSparkline();
        testFilterEngine();
        testTraceCorrelator();
        testCliEndToEnd();
        testCliGzipInput();
        testCliGzipIncompleteHeader();
        testCombinedLogFormat();
        testAccessLogVariants();
        testCliAccessLogSummary();
        System.out.println("PASS: " + passed + " assertion groups completed successfully.");
    }

    private static void check(boolean cond, String label) {
        if (!cond) {
            throw new AssertionError("FAILED: " + label);
        }
        passed++;
    }

    private static void testNdjsonParsing() throws IOException {
        String data = """
                {"ts":"2026-12-25T10:00:00Z","level":"error","msg":"DB timeout","latency_ms":142.5,"trace_id":"req-abc123"}
                {"timestamp":"2026-12-25T10:00:05Z","severity":"warning","message":"Retry queued","duration":"2s"}
                """;
        List<LogRecord> recs = LogParser.readAll(new BufferedReader(new StringReader(data)));
        check(recs.size() == 2, "ndjson record count");
        check("ERROR".equals(recs.get(0).normalizedLevel()), "ndjson level");
        check(Math.abs(recs.get(0).latencyMs() - 142.5) < 0.001, "ndjson latency_ms");
        check("req-abc123".equals(recs.get(0).traceId()), "ndjson traceId");
        check("WARN".equals(recs.get(1).normalizedLevel()), "ndjson warning alias");
        check(Math.abs(recs.get(1).latencyMs() - 2000.0) < 0.001, "ndjson duration seconds -> ms");
    }

    private static void testLogfmtParsing() throws IOException {
        String data = "time=2026-12-25T10:01:00Z level=info msg=\"request handled\" latency_ms=25 trace_id=t-999\n";
        List<LogRecord> recs = LogParser.readAll(new BufferedReader(new StringReader(data)));
        check(recs.size() == 1, "logfmt count");
        check("request handled".equals(recs.get(0).message()), "logfmt quoted msg");
        check("t-999".equals(recs.get(0).traceId()), "logfmt traceId");
        check(Math.abs(recs.get(0).latencyMs() - 25.0) < 0.001, "logfmt latency");
    }

    private static void testSlf4jWithMultilineStacktrace() throws IOException {
        String data = """
                2026-12-25T10:02:00.123Z ERROR [worker-1] Failed calling 10.0.0.5:5432 trace_id=tr-42 took=310ms
                java.lang.RuntimeException: Connection refused
                \tat com.example.Repo.query(Repo.java:88)
                Caused by: java.net.ConnectException: refused
                \t... 4 more
                2026-12-25T10:02:01.000Z INFO [main] Recovered
                """;
        List<LogRecord> recs = LogParser.readAll(new BufferedReader(new StringReader(data)));
        check(recs.size() == 2, "slf4j multiline merges stacktrace");
        check(recs.get(0).hasStackTrace(), "slf4j hasStackTrace");
        check(recs.get(0).rawLines().size() == 5, "slf4j preserves exception header and all stack lines");
        check("tr-42".equals(recs.get(0).traceId()), "slf4j inline traceId");
        check(Math.abs(recs.get(0).latencyMs() - 310.0) < 0.001, "slf4j inline took=310ms");
    }

    private static void testNormalization() {
        String a = LogNormalizer.signature("Timeout talking to 192.168.1.10:5432 for id 550e8400-e29b-41d4-a716-446655440000 after 500 ms");
        String b = LogNormalizer.signature("Timeout talking to 10.0.0.2:5432 for id 123e4567-e89b-12d3-a456-426614174000 after 1200 ms");
        check(a.equals(b), "normalizer collapses ip, uuid, and numbers");
        check(a.contains("<ip>") && a.contains("<uuid>") && a.contains("<num>"), "normalizer tokens present");
    }

    private static void testLatencyPercentiles() {
        List<Double> vals = List.of(10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0, 80.0, 90.0, 100.0);
        SummaryAnalyzer.LatencyStats stats = SummaryAnalyzer.computeLatency(vals);
        check(stats != null, "latency stats non-null");
        check(stats.p50() == 50.0, "p50 = 50");
        check(stats.p95() == 100.0, "p95 = 100");
        check(stats.p99() == 100.0, "p99 = 100");
        check(Math.abs(stats.avg() - 55.0) < 0.001, "avg = 55");
    }

    private static void testSummaryReportAndSparkline() throws IOException {
        String data = """
                2026-12-25T10:00:00Z ERROR [a] Timeout to 10.0.0.1:8080 latency=100ms
                2026-12-25T10:00:30Z ERROR [a] Timeout to 10.0.0.2:8080 latency=200ms
                2026-12-25T10:01:00Z INFO [a] Healthy latency=10ms
                """;
        List<LogRecord> recs = LogParser.readAll(new BufferedReader(new StringReader(data)));
        SummaryAnalyzer.SummaryReport report = SummaryAnalyzer.analyze(recs, 3);
        check(report.totalRecords() == 3, "summary totalRecords");
        check(report.topErrors().size() == 1, "summary groups matching error signatures");
        check(report.topErrors().get(0).count() == 2, "summary error count");
        check(report.sparkline().length() == 2, "summary 2 minute buckets sparkline");
    }

    private static void testFilterEngine() throws IOException {
        String data = """
                {"ts":"2026-12-25T10:00:00Z","level":"info","msg":"ok","service":"auth"}
                {"ts":"2026-12-25T10:05:00Z","level":"error","msg":"boom","service":"billing"}
                {"ts":"2026-12-25T10:10:00Z","level":"error","msg":"healthcheck skip","service":"billing"}
                """;
        List<LogRecord> recs = LogParser.readAll(new BufferedReader(new StringReader(data)));
        List<LogRecord> filtered = FilterEngine.filter(recs, new FilterEngine.Criteria(
                FilterEngine.rankForLevel("WARN"),
                Instant.parse("2026-12-25T10:01:00Z"),
                null,
                Map.of("service", "billing"),
                Pattern.compile("boom|skip"),
                Pattern.compile("healthcheck")
        ));
        check(filtered.size() == 1 && "boom".equals(filtered.get(0).message()), "filter engine criteria");
    }

    private static void testTraceCorrelator() throws IOException {
        LogRecord r1 = LogParser.parseSingle("{\"ts\":\"2026-12-25T10:00:00.000Z\",\"level\":\"info\",\"msg\":\"start\",\"trace_id\":\"xyz123\"}", 1);
        LogRecord r2 = LogParser.parseSingle("{\"ts\":\"2026-12-25T10:00:00.150Z\",\"level\":\"info\",\"msg\":\"db\",\"trace_id\":\"xyz123\"}", 2);
        LogRecord r3 = LogParser.parseSingle("{\"ts\":\"2026-12-25T10:00:00.400Z\",\"level\":\"info\",\"msg\":\"other\",\"trace_id\":\"other\"}", 3);
        List<TraceCorrelator.TraceHop> hops = TraceCorrelator.correlate(List.of(
                new TraceCorrelator.SourceRecord("api.log", r2),
                new TraceCorrelator.SourceRecord("edge.log", r1),
                new TraceCorrelator.SourceRecord("edge.log", r3)
        ), "xyz123");
        check(hops.size() == 2, "trace matched 2 hops");
        check("edge.log".equals(hops.get(0).source()) && hops.get(0).deltaMs() == null, "trace sorted hop 0");
        check("api.log".equals(hops.get(1).source()) && hops.get(1).deltaMs() == 150L, "trace hop 1 delta=150ms");
    }

    private static void testCliEndToEnd() throws IOException {
        Path tmp = Files.createTempFile("loglens-test-", ".log");
        try {
            Files.writeString(tmp, """
                    {"ts":"2026-12-25T10:00:00Z","level":"info","msg":"started","latency_ms":12}
                    {"ts":"2026-12-25T10:00:05Z","level":"error","msg":"fail 10.0.0.9","latency_ms":120,"trace_id":"req-1"}
                    """, StandardCharsets.UTF_8);

            CliResult summary = runCli("summary", tmp.toString(), "--json");
            check(summary.exitCode() == 0, "cli summary exit 0");
            check(summary.output().contains("\"totalRecords\":2") && summary.output().contains("<ip>"),
                    "cli summary json output");
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    private static void testCliGzipInput() throws IOException {
        Path gzipped = Files.createTempFile("loglens-test-", ".log.gz");
        try {
            try (OutputStream out = new GZIPOutputStream(Files.newOutputStream(gzipped))) {
                String line = "{\"level\":\"error\",\"msg\":\"caf\u00e9 failed\",\"trace_id\":\"req-gz\"}\n";
                out.write(line.getBytes(StandardCharsets.UTF_8));
            }
            CliResult summary = runCli("summary", gzipped.toString(), "--json");
            check(summary.exitCode() == 0 && summary.output().contains("\"totalRecords\":1"), "gzip summary");
            CliResult filter = runCli("filter", gzipped.toString(), "--level", "ERROR");
            check(filter.exitCode() == 0 && filter.output().contains("caf\u00e9 failed"), "gzip filter utf-8");
            CliResult trace = runCli("trace", "req-gz", gzipped.toString());
            check(trace.exitCode() == 0 && trace.output().contains("caf\u00e9 failed"), "gzip trace");

            Files.writeString(gzipped, "not gzip data\n", StandardCharsets.UTF_8);
            check(runCli("summary", gzipped.toString()).exitCode() == 2, "invalid gzip exit 2");
        } finally {
            Files.deleteIfExists(gzipped);
        }
    }

    private static void testCliGzipIncompleteHeader() throws IOException {
        byte[] empty = {};
        byte[] cutHeader = {0x1f, (byte) 0x8b, 0x08};
        Path gzipped = Files.createTempFile("loglens-test-", ".log.gz");
        try {
            for (byte[] content : List.of(empty, cutHeader)) {
                Files.write(gzipped, content);
                CliResult summary = runCli("summary", gzipped.toString());
                String expected = "Error: Not a valid gzip file (empty or truncated header): " + gzipped;
                check(summary.exitCode() == 2 && summary.errors().strip().equals(expected),
                        "incomplete gzip header of " + content.length + " bytes, got: " + summary.errors().strip());
            }
        } finally {
            Files.deleteIfExists(gzipped);
        }
    }

    private static void testCombinedLogFormat() {
        LogRecord rec = LogParser.parseSingle("203.0.113.7 - frank [10/Oct/2026:13:55:36 -0700] "
                + "\"GET /api/items?page=2 HTTP/1.1\" 200 2326 \"https://example.com/start\" \"Agent \\\"quoted\\\"/1.0\"", 1);
        check(Instant.parse("2026-10-10T20:55:36Z").equals(rec.timestamp()), "access timestamp with offset");
        check("INFO".equals(rec.normalizedLevel()), "access 2xx level");
        check("GET /api/items 200".equals(rec.message()), "access message, got: " + rec.message());
        check("GET".equals(rec.fields().get("method")), "access method");
        check("/api/items".equals(rec.fields().get("path")), "access path without query");
        check("200".equals(rec.fields().get("status")), "access status");
        check("2326".equals(rec.fields().get("bytes")), "access bytes");
        check("https://example.com/start".equals(rec.fields().get("referrer")), "access referrer");
        check("Agent \"quoted\"/1.0".equals(rec.fields().get("userAgent")), "access escaped quotes in agent");
        check(rec.latencyMs() == null, "access without request time has no latency");
    }

    private static void testAccessLogVariants() {
        LogRecord common = LogParser.parseSingle(
                "2001:db8::1 - - [10/Oct/2026:13:55:36 +0000] \"POST /login HTTP/2.0\" 503 -", 1);
        check("2001:db8::1".equals(common.fields().get("host")), "common log ipv6 host");
        check("0".equals(common.fields().get("bytes")), "dash bytes means zero");
        check("ERROR".equals(common.normalizedLevel()), "access 5xx level");
        check(!common.fields().containsKey("userAgent"), "common log has no agent");

        String prefix = "10.0.0.1 - - [10/Oct/2026:13:55:36 +0000] ";
        LogRecord garbage = LogParser.parseSingle(prefix + "\"\\x16\\x03\\x01\" 400 157 \"-\" \"-\"", 1);
        check("400".equals(garbage.fields().get("status")) && !garbage.fields().containsKey("path"),
                "unparseable request line keeps status only");
        check("WARN".equals(garbage.normalizedLevel()), "access 4xx level");
        LogRecord escaped = LogParser.parseSingle(prefix + "\"" + "\\x00".repeat(20_000) + "\" 400 0", 1);
        check("400".equals(escaped.fields().get("status")), "very long escaped request");

        String request = prefix + "\"GET /slow?time=9 HTTP/1.1\" 200 5 \"-\" \"curl/8\"";
        check(LogParser.parseSingle(request + " latency_ms=250", 1).latencyMs() == 250.0, "named trailing latency");
        check(LogParser.parseSingle(request + " duration=2s", 1).latencyMs() == 2000.0, "trailing duration unit");
        check(LogParser.parseSingle(request + " 0.250", 1).latencyMs() == null, "bare number has unknown unit");
        check(LogParser.parseSingle(request + " request_time=0.250", 1).latencyMs() == null,
                "request_time unit is not guessed");

        LogRecord truncated = LogParser.parseSingle(prefix + "\"GET /cut", 1);
        check(truncated.timestamp() == null && truncated.fields().isEmpty(), "malformed line stays plain text");
        LogRecord badDate = LogParser.parseSingle(
                "10.0.0.1 - - [31/Feb/2026:13:55:36 +0000] \"GET / HTTP/1.1\" 200 1", 1);
        check(badDate.timestamp() == null && "200".equals(badDate.fields().get("status")), "impossible date");
    }

    private static void testCliAccessLogSummary() throws IOException {
        Path tmp = Files.createTempFile("loglens-test-", ".log");
        try {
            Files.writeString(tmp, """
                    10.0.0.1 - - [10/Oct/2026:13:55:36 +0000] "GET /a?x=1 HTTP/1.1" 200 10 "-" "ua"
                    10.0.0.2 - - [10/Oct/2026:13:55:37 +0000] "GET /a HTTP/1.1" 404 10 "-" "ua"
                    10.0.0.3 - - [10/Oct/2026:13:55:38 +0000] "GET /b HTTP/1.1" 200 10 "-" "ua"
                    {"level":"info","msg":"not an access log","status":"999","path":"/json"}
                    """, StandardCharsets.UTF_8);
            String json = runCli("summary", tmp.toString(), "--json").output();
            check(json.contains("\"statusCounts\":{\"200\":2,\"404\":1}"), "json status counts, got: " + json);
            check(json.contains("\"topPaths\":[{\"path\":\"/a\",\"count\":2},{\"path\":\"/b\",\"count\":1}]"),
                    "json top paths, got: " + json);
            String text = runCli("summary", tmp.toString(), "--top", "1").output();
            check(text.contains("HTTP status: {200=2, 404=1}"), "text status counts, got: " + text);
            check(text.contains("/a") && !text.contains("  /b"), "--top limits paths, got: " + text);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    private record CliResult(int exitCode, String output, String errors) {}

    private static CliResult runCli(String... args) {
        PrintStream origOut = System.out;
        PrintStream origErr = System.err;
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        System.setOut(new PrintStream(buf, true, StandardCharsets.UTF_8));
        System.setErr(new PrintStream(errBuf, true, StandardCharsets.UTF_8));
        try {
            int exitCode = Main.run(args);
            return new CliResult(exitCode, buf.toString(StandardCharsets.UTF_8),
                    errBuf.toString(StandardCharsets.UTF_8));
        } finally {
            System.setOut(origOut);
            System.setErr(origErr);
        }
    }
}
