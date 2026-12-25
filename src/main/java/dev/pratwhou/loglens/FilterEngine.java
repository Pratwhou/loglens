package dev.pratwhou.loglens;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

public final class FilterEngine {
    public record Criteria(
            int minSeverityRank,
            Instant since,
            Instant until,
            Map<String, String> exactFields,
            Pattern grep,
            Pattern exclude
    ) {
        public boolean matches(LogRecord rec) {
            if (minSeverityRank > 0 && rec.severityRank() < minSeverityRank) {
                return false;
            }
            if (since != null) {
                if (rec.timestamp() == null || rec.timestamp().isBefore(since)) return false;
            }
            if (until != null) {
                if (rec.timestamp() == null || rec.timestamp().isAfter(until)) return false;
            }
            if (exactFields != null) {
                for (Map.Entry<String, String> e : exactFields.entrySet()) {
                    String actual = rec.fields().get(e.getKey());
                    if (actual == null || !actual.equals(e.getValue())) return false;
                }
            }
            if (grep != null || exclude != null) {
                String haystack = String.join("\n", rec.rawLines());
                if (grep != null && !grep.matcher(haystack).find()) return false;
                if (exclude != null && exclude.matcher(haystack).find()) return false;
            }
            return true;
        }
    }

    private FilterEngine() {}

    public static List<LogRecord> filter(List<LogRecord> records, Criteria criteria) {
        return records.stream().filter(criteria::matches).toList();
    }

    public static int rankForLevel(String level) {
        if (level == null || level.isBlank()) return 0;
        return switch (level.trim().toUpperCase()) {
            case "TRACE" -> 1;
            case "DEBUG" -> 2;
            case "INFO", "INFORMATION" -> 3;
            case "WARN", "WARNING" -> 4;
            case "ERROR", "ERR", "FATAL", "CRITICAL" -> 5;
            default -> throw new IllegalArgumentException("Unknown level: " + level);
        };
    }
}
