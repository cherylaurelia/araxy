// Toy app for the Araxy benchmark. Test data: read, never run.
package com.acme.importer;

import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Map;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class CustomerStore {

    private static final Path STAGING_DIR = Paths.get("/var/importer/staging");
    private static final Path EXPORT_DIR = Paths.get("/var/importer/exports");

    private final JdbcTemplate jdbc;

    public CustomerStore(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public List<Map<String, Object>> findByRegion(String region) {
        return jdbc.queryForList("SELECT id, name, email FROM customers WHERE region = '" + region + "'");
    }

    public List<Map<String, Object>> findByStatus(String status) {
        return jdbc.queryForList("SELECT id, name, email FROM customers WHERE status = ?", status);
    }

    public void insertCustomer(String name, String email, String region) {
        jdbc.update("INSERT INTO customers (name, email, region, status) VALUES (?, ?, ?, 'new')", name, email, region);
    }

    public int countCustomers() {
        Integer total = jdbc.queryForObject("SELECT COUNT(*) FROM customers", Integer.class);
        return total == null ? 0 : total;
    }

    public long writeStaged(String fileName, String content) throws IOException {
        Path target = Files.write(STAGING_DIR.resolve(fileName), content.getBytes(StandardCharsets.UTF_8));
        return Files.size(target);
    }

    public List<String> readStaged(String name) throws IOException {
        Path target = STAGING_DIR.resolve(name).normalize();
        if (!target.startsWith(STAGING_DIR)) {
            throw new IOException("unknown batch file");
        }
        return Files.readAllLines(target, StandardCharsets.UTF_8);
    }

    public String fetchText(String location) throws IOException {
        try (InputStream in = new URL(location).openStream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    public void saveSetting(String key, String value) {
        jdbc.update("UPDATE settings SET value = ? WHERE name = ?", value, key);
    }

    public String loadSetting(String key) {
        return jdbc.queryForObject("SELECT value FROM settings WHERE name = ?", String.class, key);
    }

    public int archive(String label) throws IOException {
        Path bundle = EXPORT_DIR.resolve(label + ".tgz");
        Process process = new ProcessBuilder("sh", "-c", "tar czf " + bundle + " -C " + STAGING_DIR + " .").start();
        try {
            return process.waitFor();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return -1;
        }
    }
}
