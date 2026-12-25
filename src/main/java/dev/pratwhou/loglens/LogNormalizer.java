package dev.pratwhou.loglens;

import java.util.regex.Pattern;

public final class LogNormalizer {
    private static final Pattern UUID_RE = Pattern.compile(
            "\\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\\b"
    );
    private static final Pattern IPV4_RE = Pattern.compile(
            "\\b(?:\\d{1,3}\\.){3}\\d{1,3}(?::\\d+)?\\b"
    );
    private static final Pattern HEX_RE = Pattern.compile("\\b0x[0-9a-fA-F]+\\b|\\b[0-9a-fA-F]{12,}\\b");
    private static final Pattern DURATION_RE = Pattern.compile("\\b\\d+(?:\\.\\d+)?(?:ms|us|µs|ns|s)\\b");
    private static final Pattern NUM_RE = Pattern.compile("\\b\\d+(?:\\.\\d+)?\\b");

    private LogNormalizer() {}

    public static String signature(String message) {
        if (message == null || message.isBlank()) {
            return "<empty>";
        }
        String s = message.trim();
        s = UUID_RE.matcher(s).replaceAll("<uuid>");
        s = IPV4_RE.matcher(s).replaceAll("<ip>");
        s = HEX_RE.matcher(s).replaceAll("<hex>");
        s = DURATION_RE.matcher(s).replaceAll("<dur>");
        s = NUM_RE.matcher(s).replaceAll("<num>");
        return s;
    }
}
