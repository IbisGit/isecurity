package org.isecurity.deluxeguard;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashMap;
import java.util.Map;

final class FingerprintScanner {
    private static final long MAX_BYTES = 128L * 1024 * 1024;
    private static final char[] HEX = "0123456789abcdef".toCharArray();
    private final Map<String, String> indicators = new HashMap<>();

    FingerprintScanner(InputStream database) throws IOException {
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(database, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                int separator = line.indexOf('\t');
                if (separator == 64 && separator + 1 < line.length()) {
                    indicators.put(line.substring(0, separator), line.substring(separator + 1));
                }
            }
        }
        if (indicators.size() < 2) throw new IOException("Threat fingerprints unavailable.");
    }

    Result scan(InputStream source) throws IOException {
        if (source == null) throw new IOException("This file could not be opened.");
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException error) {
            throw new IllegalStateException(error);
        }
        try (InputStream input = source) {
            byte[] buffer = new byte[16384];
            long total = 0;
            int read;
            while ((read = input.read(buffer)) != -1) {
                total += read;
                if (total > MAX_BYTES) throw new IOException("This file exceeds the 128 MiB scan limit.");
                digest.update(buffer, 0, read);
            }
        }

        byte[] bytes = digest.digest();
        char[] encoded = new char[bytes.length * 2];
        for (int index = 0; index < bytes.length; index++) {
            encoded[2 * index] = HEX[(bytes[index] & 0xff) >>> 4];
            encoded[2 * index + 1] = HEX[bytes[index] & 0x0f];
        }
        String hash = new String(encoded);
        return new Result(hash, indicators.get(hash));
    }

    static final class Result {
        final String fingerprint;
        final String match;

        Result(String fingerprint, String match) {
            this.fingerprint = fingerprint;
            this.match = match;
        }
    }
}
