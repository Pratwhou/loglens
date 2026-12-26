package dev.pratwhou.loglens;

import java.io.BufferedReader;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.zip.GZIPInputStream;

public final class Main {
    private static final String VERSION = "1.0.0";
    private static final String GZIP_SUFFIX = ".gz";

    private static final String HELP = """
            loglens v%s — Zero-dependency Java 17+ streaming log analyzer

            Usage:
              loglens summary [file|-] [--top N] [--json]
              loglens filter  [file|-] [--level LVL] [--since ISO] [--until ISO]
                                       [--field k=v] [--grep REGEX] [--exclude REGEX] [--json]
              loglens trace   <traceId> <file...> [--json]
              loglens tail    <file> [--poll-ms N]

            Options:
              --help, -h       Show help text
              --version, -v    Show version
              --json           Emit JSON output
            """.formatted(VERSION);

    private Main() {}

    public static void main(String[] args) {
        System.exit(run(args));
    }

    public static int run(String[] args) {
        if (args.length == 0 || hasFlag(args, "--help", "-h")) {
            System.out.print(HELP);
            return 0;
        }
        if (hasFlag(args, "--version", "-v")) {
            System.out.println(VERSION);
            return 0;
        }

        String cmd = args[0];
        boolean json = hasFlag(args, "--json");
        boolean useColor = System.console() != null && System.getenv("NO_COLOR") == null && !json;

        try {
            return switch (cmd) {
                case "summary" -> runSummary(args, json);
                case "filter" -> runFilter(args, json, useColor);
                case "trace" -> runTrace(args, json, useColor);
                case "tail" -> runTail(args, useColor);
                default -> {
                    System.err.println("Unknown command: " + cmd + "\nRun with --help for usage.");
                    yield 2;
                }
            };
        } catch (IllegalArgumentException | IOException e) {
            System.err.println("Error: " + e.getMessage());
            return 2;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return 0;
        }
    }

    private static int runSummary(String[] args, boolean json) throws IOException {
        int topN = 5;
        List<String> files = new ArrayList<>();
        for (int i = 1; i < args.length; i++) {
            String a = args[i];
            if ("--top".equals(a) && i + 1 < args.length) {
                topN = Integer.parseInt(args[++i]);
            } else if ("--json".equals(a)) {
                // handled
            } else {
                files.add(a);
            }
        }
        List<LogRecord> records = readInputs(files.isEmpty() ? List.of("-") : files);
        SummaryAnalyzer.SummaryReport report = SummaryAnalyzer.analyze(records, topN);

        if (json) {
            System.out.println(formatSummaryJson(report));
        } else {
            System.out.println("Total records: " + report.totalRecords());
            System.out.println("Levels: " + report.levelCounts());
            if (!report.sparkline().isEmpty()) {
                System.out.println("Activity: " + report.sparkline() + " (" + report.timelineBuckets().size() + " min buckets)");
            }
            if (report.latency() != null) {
                SummaryAnalyzer.LatencyStats l = report.latency();
                System.out.printf(Locale.ROOT,
                        "Latency (n=%d): min=%.1fms avg=%.1fms p50=%.1fms p95=%.1fms p99=%.1fms max=%.1fms%n",
                        l.count(), l.min(), l.avg(), l.p50(), l.p95(), l.p99(), l.max());
            }
            if (!report.statusCounts().isEmpty()) {
                System.out.println("HTTP status: " + report.statusCounts());
            }
            if (!report.topPaths().isEmpty()) {
                System.out.println("\nTop paths:");
                for (SummaryAnalyzer.PathCount p : report.topPaths()) {
                    System.out.printf(Locale.ROOT, "  %4dx  %s%n", p.count(), p.path());
                }
            }
            if (!report.topErrors().isEmpty()) {
                System.out.println("\nTop warnings/errors:");
                for (SummaryAnalyzer.ErrorGroup g : report.topErrors()) {
                    System.out.printf(Locale.ROOT, "  %4dx  (line %d)  %s%n", g.count(), g.firstLine(), g.signature());
                }
            }
        }
        return 0;
    }

    private static int runFilter(String[] args, boolean json, boolean useColor) throws IOException {
        int minRank = 0;
        Instant since = null;
        Instant until = null;
        Map<String, String> fields = new LinkedHashMap<>();
        Pattern grep = null;
        Pattern exclude = null;
        List<String> files = new ArrayList<>();

        for (int i = 1; i < args.length; i++) {
            String a = args[i];
            switch (a) {
                case "--level" -> minRank = FilterEngine.rankForLevel(requireArg(args, ++i, "--level"));
                case "--since" -> since = parseRequiredInstant(requireArg(args, ++i, "--since"), "--since");
                case "--until" -> until = parseRequiredInstant(requireArg(args, ++i, "--until"), "--until");
                case "--field" -> {
                    String kv = requireArg(args, ++i, "--field");
                    int eq = kv.indexOf('=');
                    if (eq <= 0) throw new IllegalArgumentException("--field expects key=value, got: " + kv);
                    fields.put(kv.substring(0, eq), kv.substring(eq + 1));
                }
                case "--grep" -> grep = Pattern.compile(requireArg(args, ++i, "--grep"));
                case "--exclude" -> exclude = Pattern.compile(requireArg(args, ++i, "--exclude"));
                case "--json" -> {}
                default -> files.add(a);
            }
        }

        List<LogRecord> records = readInputs(files.isEmpty() ? List.of("-") : files);
        List<LogRecord> matched = FilterEngine.filter(records, new FilterEngine.Criteria(minRank, since, until, fields, grep, exclude));

        if (json) {
            System.out.println(formatRecordsJson(matched));
        } else {
            for (LogRecord rec : matched) {
                for (int j = 0; j < rec.rawLines().size(); j++) {
                    String line = rec.rawLines().get(j);
                    System.out.println(j == 0 ? TailRunner.colorize(rec.normalizedLevel(), line, useColor) : line);
                }
            }
        }
        return matched.isEmpty() ? 1 : 0;
    }

    private static int runTrace(String[] args, boolean json, boolean useColor) throws IOException {
        List<String> positionals = new ArrayList<>();
        for (int i = 1; i < args.length; i++) {
            if (!"--json".equals(args[i])) {
                positionals.add(args[i]);
            }
        }
        if (positionals.size() < 2) {
            throw new IllegalArgumentException("Usage: loglens trace <traceId> <file...> [--json]");
        }
        String traceId = positionals.get(0);
        List<TraceCorrelator.SourceRecord> all = new ArrayList<>();
        for (int i = 1; i < positionals.size(); i++) {
            String pathStr = positionals.get(i);
            List<LogRecord> recs = readSingleSource(pathStr);
            String label = "-".equals(pathStr) ? "stdin" : Path.of(pathStr).getFileName().toString();
            for (LogRecord r : recs) {
                all.add(new TraceCorrelator.SourceRecord(label, r));
            }
        }
        List<TraceCorrelator.TraceHop> hops = TraceCorrelator.correlate(all, traceId);
        if (json) {
            StringBuilder sb = new StringBuilder();
            sb.append("{\"traceId\":\"").append(jsonEsc(traceId)).append("\",\"hops\":[");
            for (int i = 0; i < hops.size(); i++) {
                TraceCorrelator.TraceHop h = hops.get(i);
                if (i > 0) sb.append(',');
                sb.append("{\"source\":\"").append(jsonEsc(h.source()))
                        .append("\",\"deltaMs\":").append(h.deltaMs() == null ? "null" : h.deltaMs())
                        .append(",\"level\":\"").append(jsonEsc(h.record().normalizedLevel()))
                        .append("\",\"message\":\"").append(jsonEsc(h.record().message()))
                        .append("\"}");
            }
            sb.append("]}");
            System.out.println(sb);
        } else {
            for (TraceCorrelator.TraceHop h : hops) {
                String delta = h.deltaMs() == null ? "  +0ms" : String.format(Locale.ROOT, "+%4dms", h.deltaMs());
                String line = String.format(Locale.ROOT, "[%s] [%s] %s", delta, h.source(), h.record().rawLines().get(0));
                System.out.println(TailRunner.colorize(h.record().normalizedLevel(), line, useColor));
            }
        }
        return hops.isEmpty() ? 1 : 0;
    }

    private static int runTail(String[] args, boolean useColor) throws IOException, InterruptedException {
        long pollMs = 250;
        String file = null;
        for (int i = 1; i < args.length; i++) {
            if ("--poll-ms".equals(args[i]) && i + 1 < args.length) {
                pollMs = Long.parseLong(args[++i]);
            } else {
                file = args[i];
            }
        }
        if (file == null) {
            throw new IllegalArgumentException("Usage: loglens tail <file> [--poll-ms N]");
        }
        TailRunner.follow(Path.of(file), pollMs, useColor);
        return 0;
    }

    private static List<LogRecord> readInputs(List<String> files) throws IOException {
        List<LogRecord> all = new ArrayList<>();
        for (String f : files) {
            all.addAll(readSingleSource(f));
        }
        return all;
    }

    private static List<LogRecord> readSingleSource(String pathStr) throws IOException {
        if ("-".equals(pathStr)) {
            BufferedReader reader = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
            return LogParser.readAll(reader);
        }
        boolean gzipped = pathStr.toLowerCase(Locale.ROOT).endsWith(GZIP_SUFFIX);
        // The file stream is its own resource so it is closed even if the gzip header is rejected.
        // The explicit strict decoder reports malformed UTF-8 as an error, as Files.newBufferedReader always has.
        try (InputStream file = Files.newInputStream(Path.of(pathStr));
             InputStream content = gzipped ? openGzip(file, pathStr) : file;
             BufferedReader reader = new BufferedReader(
                     new InputStreamReader(content, StandardCharsets.UTF_8.newDecoder()))) {
            return LogParser.readAll(reader);
        }
    }

    private static InputStream openGzip(InputStream file, String pathStr) throws IOException {
        try {
            return new GZIPInputStream(file);
        } catch (EOFException e) {
            // The JDK gives this exception no message, which would print as "Error: null".
            throw new IOException("Not a valid gzip file (empty or truncated header): " + pathStr, e);
        }
    }

    private static String formatSummaryJson(SummaryAnalyzer.SummaryReport report) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\"totalRecords\":").append(report.totalRecords());
        sb.append(",\"levels\":{");
        int i = 0;
        for (Map.Entry<String, Integer> e : report.levelCounts().entrySet()) {
            if (i++ > 0) sb.append(',');
            sb.append('"').append(jsonEsc(e.getKey())).append("\":").append(e.getValue());
        }
        sb.append("},\"sparkline\":\"").append(jsonEsc(report.sparkline())).append("\"");
        sb.append(",\"latency\":");
        if (report.latency() == null) {
            sb.append("null");
        } else {
            SummaryAnalyzer.LatencyStats l = report.latency();
            sb.append(String.format(Locale.ROOT,
                    "{\"count\":%d,\"min\":%.2f,\"avg\":%.2f,\"p50\":%.2f,\"p95\":%.2f,\"p99\":%.2f,\"max\":%.2f}",
                    l.count(), l.min(), l.avg(), l.p50(), l.p95(), l.p99(), l.max()));
        }
        appendAccessJson(sb, report);
        sb.append(",\"topErrors\":[");
        for (int j = 0; j < report.topErrors().size(); j++) {
            SummaryAnalyzer.ErrorGroup g = report.topErrors().get(j);
            if (j > 0) sb.append(',');
            sb.append("{\"signature\":\"").append(jsonEsc(g.signature()))
                    .append("\",\"count\":").append(g.count())
                    .append(",\"firstLine\":").append(g.firstLine()).append('}');
        }
        sb.append("]}");
        return sb.toString();
    }

    // Omitted without access log records, so summaries of other formats keep their shape.
    private static void appendAccessJson(StringBuilder sb, SummaryAnalyzer.SummaryReport report) {
        if (!report.statusCounts().isEmpty()) {
            sb.append(",\"statusCounts\":{");
            sb.append(report.statusCounts().entrySet().stream()
                    .map(e -> "\"" + jsonEsc(e.getKey()) + "\":" + e.getValue())
                    .collect(Collectors.joining(",")));
            sb.append('}');
        }
        if (!report.topPaths().isEmpty()) {
            sb.append(",\"topPaths\":[");
            sb.append(report.topPaths().stream()
                    .map(p -> "{\"path\":\"" + jsonEsc(p.path()) + "\",\"count\":" + p.count() + "}")
                    .collect(Collectors.joining(",")));
            sb.append(']');
        }
    }

    private static String formatRecordsJson(List<LogRecord> records) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < records.size(); i++) {
            LogRecord r = records.get(i);
            if (i > 0) sb.append(',');
            sb.append("{\"line\":").append(r.lineNumber())
                    .append(",\"level\":\"").append(jsonEsc(r.normalizedLevel()))
                    .append("\",\"message\":\"").append(jsonEsc(r.message()))
                    .append("\",\"stackLines\":").append(Math.max(0, r.rawLines().size() - 1))
                    .append('}');
        }
        sb.append(']');
        return sb.toString();
    }

    private static String jsonEsc(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                .replace("\t", "\\t");
    }

    private static boolean hasFlag(String[] args, String... flags) {
        for (String a : args) {
            for (String f : flags) {
                if (f.equals(a)) return true;
            }
        }
        return false;
    }

    private static String requireArg(String[] args, int idx, String flag) {
        if (idx >= args.length) {
            throw new IllegalArgumentException("Missing value for " + flag);
        }
        return args[idx];
    }

    private static Instant parseRequiredInstant(String raw, String flag) {
        Instant parsed = LogParser.parseInstant(raw);
        if (parsed == null) {
            throw new IllegalArgumentException("Invalid ISO-8601 timestamp for " + flag + ": " + raw);
        }
        return parsed;
    }
}
