// Toy app for the Araxy benchmark. Test data: read, never run.
package com.acme.importer;

import java.io.IOException;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;

import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

@Service
public class ImportService {

    private static final String LABEL_KEY = "export.label";

    private final CustomerStore store;

    public ImportService(CustomerStore store) {
        this.store = store;
    }

    public List<Map<String, Object>> customersInRegion(String region) {
        return store.findByRegion(region.trim());
    }

    public List<Map<String, Object>> customersWithStatus(String status) {
        return store.findByStatus(status.trim());
    }

    public long stageBatch(String fileName, String body) throws IOException {
        String content = body.replace("\r\n", "\n");
        return store.writeStaged(fileName, content);
    }

    public int countStagedRows(String name) throws IOException {
        List<String> lines = store.readStaged(name);
        return Math.max(0, lines.size() - 1);
    }

    public int importFromRemote(String sourceUrl) throws IOException {
        String csv = store.fetchText(sourceUrl);
        return importRows(csv);
    }

    private int importRows(String csv) {
        int imported = 0;
        for (String line : csv.split("\n")) {
            String[] cols = line.split(",");
            if (cols.length < 3) {
                continue;
            }
            store.insertCustomer(cols[0].trim(), cols[1].trim(), cols[2].trim());
            imported++;
        }
        return imported;
    }

    public void updateExportLabel(String archiveLabel) {
        store.saveSetting(LABEL_KEY, archiveLabel);
    }

    @Scheduled(cron = "0 30 2 * * *")
    public void nightlyExport() throws IOException {
        String label = store.loadSetting(LABEL_KEY);
        store.archive(label + "-" + LocalDate.now());
    }

    public int archiveJob(String jobId) throws IOException {
        long id = Long.parseLong(jobId);
        return store.archive("job-" + id);
    }

    public Map<String, Object> summary() {
        return Map.of("customers", store.countCustomers());
    }
}
