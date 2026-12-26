package dev.pratwhou.loglens;

import java.io.BufferedReader;
import java.io.IOException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.time.format.ResolverStyle;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class LogParser {
    private static final Pattern SLF4J_PATTERN = Pattern.compile(
            "^(\\d{4}-\\d{2}-\\d{2}[T ]\\d{2}:\\d{2}:\\d{2}(?:[.,]\\d{1,9})?(?:Z|[+-]\\d{2}:?\\d{2})?)\\s+"
                    + "(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|ERR|FATAL|CRITICAL)\\s+"
                    + "(?:\\[([^\\]]+)\\]\\s+)?(.*)$"
    );
    private static final Pattern LOGFMT_PAIR = Pattern.compile(
            "([A-Za-z_][A-Za-z0-9_.-]*)=(\"([^\"\\\\]*(?:\\\\.[^\"\\\\]*)*)\"|[^\\s]+)"
    );
    private static final Pattern LATENCY_SUFFIX = Pattern.compile(
            "(?:latency|duration|took|elapsed|time)(?:_?ms)?\\s*[=:]\\s*(\\d+(?:\\.\\d+)?)\\s*(ms|s|us|µs)?",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern TRACE_INLINE = Pattern.compile(
            "(?:trace_?id|request_?id|req_?id|correlation_?id|traceId|requestId)\\s*[=:]\\s*\"?([A-Za-z0-9_-]{4,})\"?",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern EXCEPTION_HEADER = Pattern.compile(
            "^[A-Za-z_$][A-Za-z0-9_.$]*(?:Exception|Error|Throwable)(?::.*)?$"
    );
    // Apache/Nginx Common and Combined formats. Possessive quoted strings keep long escaped requests off the stack.
    private static final String QUOTED = "\"((?>\\\\.|[^\"\\\\]++)*+)\"";
    private static final Pattern ACCESS_LOG = Pattern.compile(
            "^(\\S+) (\\S+) (.+?) \\[(\\d{2}/[A-Za-z]{3}/\\d{4}:\\d{2}:\\d{2}:\\d{2} [+-]\\d{4})\\] "
                    + QUOTED + " (\\d{3}) (\\d+|-)"
                    + "(?: " + QUOTED + " " + QUOTED + ")?"
                    + "(?:\\s+(.*))?$"
    );
    private static final Pattern REQUEST_LINE = Pattern.compile("^([A-Z]+) (\\S+)(?: HTTP/\\d(?:\\.\\d)?)?$");
    private static final DateTimeFormatter ACCESS_TS = DateTimeFormatter
            .ofPattern("dd/MMM/uuuu:HH:mm:ss xx", Locale.US)
            .withResolverStyle(ResolverStyle.STRICT);
    private static final DateTimeFormatter SPACE_TS =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss[.SSS]");

    private LogParser() {}

    public static List<LogRecord> readAll(BufferedReader reader) throws IOException {
        List<LogRecord> records = new ArrayList<>();
        String line;
        long lineNo = 0;
        Builder current = null;

        while ((line = reader.readLine()) != null) {
            lineNo++;
            if (line.isBlank()) {
                continue;
            }
            if (current != null && isContinuationLine(line)) {
                current.rawLines.add(line);
                continue;
            }
            if (current != null) {
                records.add(current.build());
            }
            current = parseStartLine(line, lineNo);
        }
        if (current != null) {
            records.add(current.build());
        }
        return records;
    }

    public static LogRecord parseSingle(String line, long lineNumber) {
        return parseStartLine(line, lineNumber).build();
    }

    public static boolean isContinuationLine(String line) {
        if (line.isEmpty()) return false;
        char first = line.charAt(0);
        if (first == '\t') return true;
        if (line.startsWith("    at ") || line.startsWith("  at ") || line.startsWith("Caused by:")
                || line.startsWith("Suppressed:") || line.startsWith("\t... ")) {
            return true;
        }
        if (line.startsWith("... ") && line.endsWith(" more")) {
            return true;
        }
        if (EXCEPTION_HEADER.matcher(line).matches()) {
            return true;
        }
        return line.startsWith("Traceback (most recent call last):");
    }

    private static Builder parseStartLine(String line, long lineNo) {
        String trimmed = line.trim();
        if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
            Map<String, String> json = parseFlatJsonObject(trimmed);
            if (!json.isEmpty()) {
                Instant ts = parseInstant(firstOf(json, "ts", "timestamp", "time", "@timestamp"));
                String level = firstOf(json, "level", "severity", "lvl");
                String msg = firstOf(json, "msg", "message", "error");
                if (msg == null) msg = trimmed;
                Double latency = extractLatency(json, msg);
                String traceId = firstOf(json, "trace_id", "traceId", "request_id", "requestId", "req_id", "correlation_id");
                if (traceId == null) traceId = extractRegex(TRACE_INLINE, msg);
                return new Builder(ts, level, msg, json, line, latency, traceId, lineNo);
            }
        }

        Matcher slf = SLF4J_PATTERN.matcher(line);
        if (slf.matches()) {
            Instant ts = parseInstant(slf.group(1));
            String level = slf.group(2);
            String thread = slf.group(3);
            String msg = slf.group(4).trim();
            Map<String, String> fields = new LinkedHashMap<>();
            if (thread != null) fields.put("thread", thread);
            fields.putAll(parsePairs(msg));
            Double latency = extractLatency(fields, msg);
            String traceId = firstOf(fields, "trace_id", "traceId", "request_id", "requestId", "req_id");
            if (traceId == null) traceId = extractRegex(TRACE_INLINE, msg);
            return new Builder(ts, level, msg, fields, line, latency, traceId, lineNo);
        }

        Matcher access = ACCESS_LOG.matcher(line);
        if (access.matches()) {
            return parseAccessLine(access, line, lineNo);
        }

        // logfmt fallback when at least 2 key=value pairs exist
        Map<String, String> kvFields = parsePairs(line);
        if (kvFields.size() >= 2 && (kvFields.containsKey("level") || kvFields.containsKey("msg") || kvFields.containsKey("ts") || kvFields.containsKey("time"))) {
            Instant ts = parseInstant(firstOf(kvFields, "ts", "time", "timestamp"));
            String level = firstOf(kvFields, "level", "severity", "lvl");
            String msg = firstOf(kvFields, "msg", "message");
            if (msg == null) msg = line;
            Double latency = extractLatency(kvFields, line);
            String traceId = firstOf(kvFields, "trace_id", "traceId", "request_id", "requestId", "req_id");
            return new Builder(ts, level, msg, kvFields, line, latency, traceId, lineNo);
        }

        Map<String, String> empty = new LinkedHashMap<>();
        return new Builder(null, "INFO", line, empty, line, extractLatency(empty, line), extractRegex(TRACE_INLINE, line), lineNo);
    }

    private static Builder parseAccessLine(Matcher access, String line, long lineNo) {
        // Only named key=value pairs after the standard columns count: a bare number has no known unit.
        Map<String, String> fields = new LinkedHashMap<>(parsePairs(Objects.requireNonNullElse(access.group(10), "")));
        Double latency = extractLatency(fields, "");
        fields.put("host", access.group(1));
        fields.put("status", access.group(6));
        fields.put("bytes", "-".equals(access.group(7)) ? "0" : access.group(7));
        if (access.group(8) != null) {
            fields.put("referrer", unescape(access.group(8)));
            fields.put("userAgent", unescape(access.group(9)));
        }
        String request = unescape(access.group(5));
        Matcher requestLine = REQUEST_LINE.matcher(request);
        if (requestLine.matches()) {
            String path = requestLine.group(2).split("\\?", 2)[0];
            fields.put("method", requestLine.group(1));
            fields.put("path", path);
            request = requestLine.group(1) + " " + path;
        }
        Builder builder = new Builder(parseAccessTime(access.group(4)), levelForStatus(access.group(6)),
                request + " " + access.group(6), fields, line, latency, extractRegex(TRACE_INLINE, line), lineNo);
        builder.accessLog = true;
        return builder;
    }

    private static Instant parseAccessTime(String raw) {
        try {
            return OffsetDateTime.parse(raw, ACCESS_TS).toInstant();
        } catch (DateTimeParseException impossibleDate) {
            return null;
        }
    }

    private static String levelForStatus(String status) {
        return switch (status.charAt(0)) {
            case '5' -> "ERROR";
            case '4' -> "WARN";
            default -> "INFO";
        };
    }

    private static Map<String, String> parsePairs(String text) {
        Map<String, String> pairs = new LinkedHashMap<>();
        Matcher kv = LOGFMT_PAIR.matcher(text);
        while (kv.find()) {
            pairs.put(kv.group(1), kv.group(3) != null ? unescape(kv.group(3)) : kv.group(2));
        }
        return pairs;
    }

    static Map<String, String> parseFlatJsonObject(String json) {
        Map<String, String> out = new LinkedHashMap<>();
        int i = 1;
        int n = json.length() - 1;
        while (i < n) {
            i = skipWs(json, i, n);
            if (i >= n || json.charAt(i) == '}') break;
            if (json.charAt(i) == ',') {
                i++;
                continue;
            }
            if (json.charAt(i) != '"') return Map.of();
            String[] keyRes = readJsonString(json, i, n);
            if (keyRes == null) return Map.of();
            String key = keyRes[0];
            i = skipWs(json, Integer.parseInt(keyRes[1]), n);
            if (i >= n || json.charAt(i) != ':') return Map.of();
            i = skipWs(json, i + 1, n);
            if (i >= n) return Map.of();

            char ch = json.charAt(i);
            if (ch == '"') {
                String[] valRes = readJsonString(json, i, n);
                if (valRes == null) return Map.of();
                out.put(key, valRes[0]);
                i = Integer.parseInt(valRes[1]);
            } else if (ch == '{' || ch == '[') {
                int start = i;
                int end = skipNested(json, i, n);
                if (end < 0) return Map.of();
                out.put(key, json.substring(start, end));
                i = end;
            } else {
                int start = i;
                while (i < n && json.charAt(i) != ',' && json.charAt(i) != '}') i++;
                out.put(key, json.substring(start, i).trim());
            }
        }
        return out;
    }

    private static int skipWs(String s, int i, int n) {
        while (i < n && Character.isWhitespace(s.charAt(i))) i++;
        return i;
    }

    private static String[] readJsonString(String s, int start, int n) {
        StringBuilder sb = new StringBuilder();
        int i = start + 1;
        while (i < n) {
            char c = s.charAt(i++);
            if (c == '"') {
                return new String[]{sb.toString(), String.valueOf(i)};
            }
            if (c == '\\' && i < n) {
                char esc = s.charAt(i++);
                switch (esc) {
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    case '"' -> sb.append('"');
                    case '\\' -> sb.append('\\');
                    case '/' -> sb.append('/');
                    case 'u' -> {
                        if (i + 4 <= n) {
                            sb.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                            i += 4;
                        }
                    }
                    default -> sb.append(esc);
                }
            } else {
                sb.append(c);
            }
        }
        return null;
    }

    private static int skipNested(String s, int start, int n) {
        int depth = 0;
        boolean inStr = false;
        for (int i = start; i < n; i++) {
            char c = s.charAt(i);
            if (inStr) {
                if (c == '\\') i++;
                else if (c == '"') inStr = false;
            } else {
                if (c == '"') inStr = true;
                else if (c == '{' || c == '[') depth++;
                else if (c == '}' || c == ']') {
                    depth--;
                    if (depth == 0) return i + 1;
                }
            }
        }
        return -1;
    }

    public static Instant parseInstant(String raw) {
        if (raw == null || raw.isBlank()) return null;
        String s = raw.trim().replace(',', '.');
        try {
            return Instant.parse(s);
        } catch (DateTimeParseException ignored) {}
        try {
            return java.time.OffsetDateTime.parse(s).toInstant();
        } catch (DateTimeParseException ignored) {}
        try {
            String normalized = s.replace('T', ' ');
            return LocalDateTime.parse(normalized, SPACE_TS).toInstant(ZoneOffset.UTC);
        } catch (DateTimeParseException ignored) {}
        return null;
    }

    private static Double extractLatency(Map<String, String> fields, String msg) {
        for (String key : List.of("latency_ms", "latencyMs", "duration_ms", "durationMs", "elapsed_ms", "latency", "duration", "took")) {
            String v = fields.get(key);
            if (v != null && !v.isBlank()) {
                Double parsed = parseDurationMs(v);
                if (parsed != null) return parsed;
            }
        }
        Matcher m = LATENCY_SUFFIX.matcher(msg);
        if (m.find()) {
            double val = Double.parseDouble(m.group(1));
            String unit = m.group(2) == null ? "ms" : m.group(2).toLowerCase();
            return switch (unit) {
                case "s" -> val * 1000.0;
                case "us", "µs" -> val / 1000.0;
                default -> val;
            };
        }
        return null;
    }

    private static Double parseDurationMs(String raw) {
        String s = raw.trim().toLowerCase();
        try {
            if (s.endsWith("ms")) return Double.parseDouble(s.substring(0, s.length() - 2).trim());
            if (s.endsWith("us") || s.endsWith("µs")) return Double.parseDouble(s.substring(0, s.length() - 2).trim()) / 1000.0;
            if (s.endsWith("s")) return Double.parseDouble(s.substring(0, s.length() - 1).trim()) * 1000.0;
            return Double.parseDouble(s);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static String firstOf(Map<String, String> map, String... keys) {
        for (String k : keys) {
            String v = map.get(k);
            if (v != null && !v.isBlank()) return v;
        }
        return null;
    }

    private static String extractRegex(Pattern p, String text) {
        Matcher m = p.matcher(text);
        return m.find() ? m.group(1) : null;
    }

    private static String unescape(String s) {
        return s.replace("\\\"", "\"").replace("\\\\", "\\").replace("\\n", "\n");
    }

    private static final class Builder {
        final Instant ts;
        final String level;
        final String message;
        final Map<String, String> fields;
        final List<String> rawLines = new ArrayList<>();
        final Double latencyMs;
        final String traceId;
        final long lineNumber;
        boolean accessLog;

        Builder(Instant ts, String level, String message, Map<String, String> fields,
                String firstLine, Double latencyMs, String traceId, long lineNumber) {
            this.ts = ts;
            this.level = level;
            this.message = message;
            this.fields = fields;
            this.rawLines.add(firstLine);
            this.latencyMs = latencyMs;
            this.traceId = traceId;
            this.lineNumber = lineNumber;
        }

        LogRecord build() {
            return new LogRecord(ts, level, message, Map.copyOf(fields), List.copyOf(rawLines), latencyMs, traceId, lineNumber, accessLog);
        }
    }
}
