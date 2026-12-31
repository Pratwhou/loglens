package dev.pratwhou.loglens;

import java.time.Instant;
import java.util.List;
import java.util.Map;

public record LogRecord(
        Instant timestamp,
        String level,
        String message,
        Map<String, String> fields,
        List<String> rawLines,
        Double latencyMs,
        String traceId,
        long lineNumber,
        boolean accessLog
) {
    public String normalizedLevel() {
        if (level == null || level.isBlank()) {
            return "UNKNOWN";
        }
        return switch (level.toUpperCase()) {
            case "WARNING" -> "WARN";
            case "ERR", "FATAL", "CRITICAL" -> "ERROR";
            case "INFORMATION" -> "INFO";
            default -> level.toUpperCase();
        };
    }

    public int severityRank() {
        return switch (normalizedLevel()) {
            case "TRACE" -> 1;
            case "DEBUG" -> 2;
            case "INFO" -> 3;
            case "WARN" -> 4;
            case "ERROR" -> 5;
            default -> 0;
        };
    }

    public boolean hasStackTrace() {
        return rawLines.size() > 1;
    }
}
