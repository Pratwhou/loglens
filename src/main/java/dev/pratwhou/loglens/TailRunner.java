package dev.pratwhou.loglens;

import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

public final class TailRunner {
    private TailRunner() {}

    public static void follow(Path path, long pollMs, boolean useColor) throws IOException, InterruptedException {
        long pointer = path.toFile().length();
        while (!Thread.currentThread().isInterrupted()) {
            long len = path.toFile().length();
            if (len < pointer) {
                // File truncated or rotated
                pointer = 0;
            }
            if (len > pointer) {
                try (RandomAccessFile raf = new RandomAccessFile(path.toFile(), "r")) {
                    raf.seek(pointer);
                    String raw;
                    while ((raw = raf.readLine()) != null) {
                        String line = new String(raw.getBytes(StandardCharsets.ISO_8859_1), StandardCharsets.UTF_8);
                        LogRecord rec = LogParser.parseSingle(line, 0);
                        System.out.println(colorize(rec.normalizedLevel(), line, useColor));
                    }
                    pointer = raf.getFilePointer();
                }
            }
            Thread.sleep(Math.max(50, pollMs));
        }
    }

    public static String colorize(String level, String line, boolean useColor) {
        if (!useColor) return line;
        return switch (level) {
            case "ERROR" -> "\u001b[31m" + line + "\u001b[0m";
            case "WARN" -> "\u001b[33m" + line + "\u001b[0m";
            case "INFO" -> "\u001b[36m" + line + "\u001b[0m";
            case "DEBUG", "TRACE" -> "\u001b[90m" + line + "\u001b[0m";
            default -> line;
        };
    }
}
