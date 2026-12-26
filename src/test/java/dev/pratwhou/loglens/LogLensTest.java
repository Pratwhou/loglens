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
