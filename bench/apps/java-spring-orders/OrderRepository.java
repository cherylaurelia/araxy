// Toy app for the Araxy benchmark. Test data: read, never run.
package com.example.orders;

import java.util.List;
import java.util.Map;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class OrderRepository {

    private final JdbcTemplate jdbc;

    public OrderRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public List<Map<String, Object>> findByStatus(String status) {
        return jdbc.queryForList(
                "SELECT id, customer, total, status FROM orders WHERE status = ? ORDER BY id DESC", status);
    }

    public int countOpen() {
        Integer count = jdbc.queryForObject(
                "SELECT COUNT(*) FROM orders WHERE status = 'OPEN'", Integer.class);
        return count == null ? 0 : count;
    }

    public List<Map<String, Object>> searchByCustomer(String customer) {
        String sql = "SELECT id, customer, total, status FROM orders WHERE customer LIKE '%"
                + customer + "%' ORDER BY id DESC";
        return jdbc.queryForList(sql);
    }
}
