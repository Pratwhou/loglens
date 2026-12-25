package dev.pratwhou.loglens;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

public final class TraceCorrelator {
    public record TraceHop(String source, LogRecord record, Long deltaMs) {}

    public record SourceRecord(String source, LogRecord record) {}

    private TraceCorrelator() {}

    public static List<TraceHop> correlate(List<SourceRecord> inputs, String traceId) {
        List<SourceRecord> matched = new ArrayList<>();
        for (SourceRecord sr : inputs) {
            boolean direct = traceId.equals(sr.record().traceId());
            boolean rawMatch = sr.record().rawLines().stream().anyMatch(l -> l.contains(traceId));
            if (direct || rawMatch) {
                matched.add(sr);
            }
        }

        matched.sort(Comparator.comparing(
                sr -> sr.record().timestamp(),
                Comparator.nullsLast(Comparator.naturalOrder())
        ));

        List<TraceHop> hops = new ArrayList<>(matched.size());
        Instant prevTs = null;
        for (SourceRecord sr : matched) {
            Instant ts = sr.record().timestamp();
            Long delta = null;
            if (prevTs != null && ts != null) {
                delta = Duration.between(prevTs, ts).toMillis();
            }
            if (ts != null) {
                prevTs = ts;
            }
            hops.add(new TraceHop(sr.source(), sr.record(), delta));
        }
        return hops;
    }
}
