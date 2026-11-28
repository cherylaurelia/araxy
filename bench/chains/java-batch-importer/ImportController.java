// Toy app for the Araxy benchmark. Test data: read, never run.
package com.acme.importer;

import java.io.IOException;
import java.util.List;
import java.util.Map;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class ImportController {

    private final ImportService importService;

    public ImportController(ImportService importService) {
        this.importService = importService;
    }

    @GetMapping("/customers/region")
    public List<Map<String, Object>> searchByRegion(@RequestParam("region") String region) {
        return importService.customersInRegion(region);
    }

    @GetMapping("/customers/status")
    public List<Map<String, Object>> listByStatus(@RequestParam("status") String status) {
        return importService.customersWithStatus(status);
    }

    @PostMapping("/batches")
    public long uploadBatch(@RequestParam("fileName") String fileName, @RequestBody String body) throws IOException {
        return importService.stageBatch(fileName, body);
    }

    @GetMapping("/batches/rows")
    public int stagedRows(@RequestParam("name") String name) throws IOException {
        return importService.countStagedRows(name);
    }

    @PostMapping("/import/remote")
    public int importRemote(@RequestParam("sourceUrl") String sourceUrl) throws IOException {
        return importService.importFromRemote(sourceUrl);
    }

    @PostMapping("/export/settings")
    public void saveExportSettings(@RequestParam("archiveLabel") String archiveLabel) {
        importService.updateExportLabel(archiveLabel);
    }

    @PostMapping("/export/rerun")
    public int rerunExport(@RequestParam("jobId") String jobId) throws IOException {
        return importService.archiveJob(jobId);
    }

    @GetMapping("/stats")
    public Map<String, Object> stats() {
        return importService.summary();
    }
}
