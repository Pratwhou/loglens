package dev.pratwhou.loglens;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

public final class SummaryAnalyzer {
    private static final char[] SPARKS = {'▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'};
    private static final DateTimeFormatter MINUTE_FMT =
            DateTimeFormatter.ofPattern("HH:mm").withZone(ZoneOffset.UTC);

    public record ErrorGroup(String signature, int count, long firstLine) {}

    public record LatencyStats(int count, double min, double avg, double p50, double p95, double p99, double max) {}

    public record PathCount(String path, int count) {}

    public record SummaryReport(
            int totalRecords,
            Map<String, Integer> levelCounts,
            List<ErrorGroup> topErrors,
            LatencyStats latency,
            Map<String, Integer> timelineBuckets,
            String sparkline,
            Map<String, Integer> statusCounts,
            List<PathCount> topPaths
    ) {}

    private SummaryAnalyzer() {}

    public static SummaryReport analyze(List<LogRecord> records, int topN) {
        Map<String, Integer> levels = new LinkedHashMap<>();
        Map<String, int[]> errCounts = new HashMap<>();
        Map<String, Long> errFirstLine = new HashMap<>();
        List<Double> latencies = new ArrayList<>();
        Map<Long, Integer> minuteBuckets = new TreeMap<>();
        Map<String, Integer> statuses = new TreeMap<>();
        Map<String, Integer> paths = new HashMap<>();

        for (LogRecord rec : records) {
            String lvl = rec.normalizedLevel();
            levels.merge(lvl, 1, Integer::sum);

            if (rec.severityRank() >= 4) {
                String sig = LogNormalizer.signature(rec.message());
                errCounts.computeIfAbsent(sig, k -> new int[1])[0]++;
                errFirstLine.putIfAbsent(sig, rec.lineNumber());
            }

            if (rec.latencyMs() != null) {
                latencies.add(rec.latencyMs());
            }

            // Only access logs: other formats may use "status" or "path" for something else.
            if (rec.accessLog()) {
                statuses.merge(rec.fields().get("status"), 1, Integer::sum);
                String path = rec.fields().get("path");
                if (path != null) paths.merge(path, 1, Integer::sum);
            }

            if (rec.timestamp() != null) {
                long epochMinute = rec.timestamp().getEpochSecond() / 60;
                minuteBuckets.merge(epochMinute, 1, Integer::sum);
            }
        }

        List<ErrorGroup> topErrors = errCounts.entrySet().stream()
                .map(e -> new ErrorGroup(e.getKey(), e.getValue()[0], errFirstLine.getOrDefault(e.getKey(), 0L)))
                .sorted(Comparator.comparingInt(ErrorGroup::count).reversed()
                        .thenComparing(ErrorGroup::signature))
                .limit(Math.max(1, topN))
                .toList();

        List<PathCount> topPaths = paths.entrySet().stream()
                .map(e -> new PathCount(e.getKey(), e.getValue()))
                .sorted(Comparator.comparingInt(PathCount::count).reversed()
                        .thenComparing(PathCount::path))
                .limit(Math.max(1, topN))
                .toList();

        LatencyStats latencyStats = computeLatency(latencies);

        Map<String, Integer> timeline = new LinkedHashMap<>();
        for (Map.Entry<Long, Integer> e : minuteBuckets.entrySet()) {
            timeline.put(MINUTE_FMT.format(Instant.ofEpochSecond(e.getKey() * 60)), e.getValue());
        }
        String spark = buildSparkline(new ArrayList<>(minuteBuckets.values()));

        return new SummaryReport(records.size(), levels, topErrors, latencyStats, timeline, spark,
                statuses, topPaths);
    }

    public static LatencyStats computeLatency(List<Double> values) {
        if (values.isEmpty()) {
            return null;
        }
        List<Double> sorted = new ArrayList<>(values);
        Collections.sort(sorted);
        double sum = 0;
        for (double v : sorted) sum += v;
        return new LatencyStats(
                sorted.size(),
                sorted.get(0),
                sum / sorted.size(),
                percentile(sorted, 0.50),
                percentile(sorted, 0.95),
                percentile(sorted, 0.99),
                sorted.get(sorted.size() - 1)
        );
    }

    public static double percentile(List<Double> sorted, double p) {
        if (sorted.isEmpty()) return 0.0;
        if (sorted.size() == 1) return sorted.get(0);
        int idx = (int) Math.ceil(p * sorted.size()) - 1;
        idx = Math.max(0, Math.min(sorted.size() - 1, idx));
        return sorted.get(idx);
    }

    public static String buildSparkline(List<Integer> counts) {
        if (counts.isEmpty()) return "";
        int max = counts.stream().mapToInt(Integer::intValue).max().orElse(1);
        StringBuilder sb = new StringBuilder(counts.size());
        for (int c : counts) {
            int idx = max == 0 ? 0 : (int) Math.round(((double) c / max) * (SPARKS.length - 1));
            sb.append(SPARKS[Math.max(0, Math.min(SPARKS.length - 1, idx))]);
        }
        return sb.toString();
    }
}
