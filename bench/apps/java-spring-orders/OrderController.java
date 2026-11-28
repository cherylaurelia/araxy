// Toy app for the Araxy benchmark. Test data: read, never run.
package com.example.orders;

import java.io.ByteArrayInputStream;
import java.io.ObjectInputStream;
import java.io.StringReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Map;
import java.util.Set;

import javax.xml.parsers.DocumentBuilderFactory;

import org.springframework.web.bind.annotation.*;
import org.w3c.dom.Document;
import org.xml.sax.InputSource;

@RestController
@RequestMapping("/orders")
public class OrderController {

    private static final Path INVOICE_DIR = Paths.get("/var/orders/invoices");
    private static final Path SLIP_DIR = Paths.get("/var/orders/slips").toAbsolutePath().normalize();
    private static final Set<String> PRINTERS = Set.of("warehouse-1", "warehouse-2", "front-desk");

    private final OrderRepository orders;

    public OrderController(OrderRepository orders) {
        this.orders = orders;
    }

    @GetMapping("/search")
    public List<Map<String, Object>> search(@RequestParam("customer") String customer) {
        return orders.searchByCustomer(customer.trim());
    }

    @GetMapping("/slips")
    public byte[] packingSlip(@RequestParam("file") String name) throws Exception {
        Path file = SLIP_DIR.resolve(name).normalize();
        if (!file.startsWith(SLIP_DIR)) {
            throw new IllegalArgumentException("Unknown packing slip");
        }
        return Files.readAllBytes(file);
    }

    @GetMapping("/report")
    public String exportReport(@RequestParam("month") String month) throws Exception {
        Process process = new ProcessBuilder("sh", "-c", "/opt/orders/bin/monthly-report " + month).start();
        return new String(process.getInputStream().readAllBytes());
    }

    @PostMapping("/manifest")
    public String manifestCarrier(@RequestBody String xml) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        Document doc = factory.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));
        return doc.getDocumentElement().getAttribute("carrier");
    }

    @PostMapping("/cart/restore")
    public Object restoreCart(@RequestBody byte[] data) throws Exception {
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(data))) {
            return in.readObject();
        }
    }

    @GetMapping("/open-count")
    public int openCount() {
        return orders.countOpen();
    }

    @GetMapping("/invoices")
    public byte[] invoice(@RequestParam("file") String fileName) throws Exception {
        Path file = INVOICE_DIR.resolve(fileName);
        return Files.readAllBytes(file);
    }

    @GetMapping
    public List<Map<String, Object>> byStatus(@RequestParam("status") String status) {
        return orders.findByStatus(status.toUpperCase());
    }

    @PostMapping("/import")
    public int importOrders(@RequestBody String xml) throws Exception {
        Document doc = DocumentBuilderFactory.newInstance().newDocumentBuilder()
                .parse(new InputSource(new StringReader(xml)));
        return doc.getElementsByTagName("order").getLength();
    }

    @PostMapping("/{id}/label")
    public String printLabel(@PathVariable("id") long id, @RequestParam("printer") String printer) throws Exception {
        if (!PRINTERS.contains(printer)) {
            throw new IllegalArgumentException("Unknown printer");
        }
        Path label = Paths.get("/var/orders/labels", "label-" + id + ".pdf");
        new ProcessBuilder("lp", "-d", printer, label.toString()).start().waitFor();
        return "queued";
    }
}
