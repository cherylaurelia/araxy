// Toy app for the Araxy benchmark. Test data: read, never run.
package com.example.portal;

import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.util.Map;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathFactory;
import org.w3c.dom.Document;

@WebServlet("/portal/*")
public class PortalServlet extends HttpServlet {

    private static final Map<String, String> LANDING_PAGES = Map.of("hr", "/portal/hr", "payroll", "/portal/payroll");
    private static final Map<String, String> HOLIDAY_FEEDS = Map.of(
            "uk", "https://calendar.example.com/feeds/uk.ics", "us", "https://calendar.example.com/feeds/us.ics");
    private final StaffDirectory directory = new StaffDirectory();

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        resp.setContentType("text/plain;charset=UTF-8");
        try {
            switch (String.valueOf(req.getPathInfo())) {
                case "/welcome" -> showWelcome(req, resp);
                case "/section" -> openSection(req, resp);
                case "/profile" -> showProfile(req, resp);
                case "/holidays" -> holidayFeed(req, resp);
                case "/shift" -> showShift(req, resp);
                case "/notices" -> showNotices(req, resp);
                case "/badge" -> resp.getWriter().println(directory.findByEmployeeNumber(req.getParameter("employee")));
                case "/avatar" -> proxyAvatar(req, resp);
                case "/logout" -> logout(req, resp);
                default -> resp.sendError(HttpServletResponse.SC_NOT_FOUND);
            }
        } catch (Exception e) {
            resp.sendError(HttpServletResponse.SC_INTERNAL_SERVER_ERROR);
        }
    }

    private void showWelcome(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String name = req.getParameter("name");
        resp.setContentType("text/html;charset=UTF-8");
        resp.getWriter().println("<h1>Welcome back, " + name + "</h1>");
    }

    private void openSection(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String target = LANDING_PAGES.getOrDefault(req.getParameter("section"), "/portal/home");
        resp.sendRedirect(target);
    }

    private void showProfile(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String uid = req.getParameter("uid");
        resp.getWriter().println(String.join("\n", directory.findByUid(uid)));
    }

    private void holidayFeed(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String feed = HOLIDAY_FEEDS.get(req.getParameter("region"));
        if (feed == null) {
            resp.sendError(HttpServletResponse.SC_NOT_FOUND);
            return;
        }
        resp.setContentType("text/calendar");
        try (InputStream in = new URL(feed).openStream()) {
            in.transferTo(resp.getOutputStream());
        }
    }

    private Document loadRoster() throws Exception {
        return DocumentBuilderFactory.newInstance().newDocumentBuilder().parse("/srv/portal/roster.xml");
    }

    private void showShift(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String staffId = req.getParameter("staffId");
        XPath xpath = XPathFactory.newInstance().newXPath();
        resp.getWriter().println(xpath.evaluate("/roster/shift[@staff='" + staffId + "']/start", loadRoster()));
    }

    private void showNotices(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        int page = Integer.parseInt(req.getParameter("page"));
        resp.setContentType("text/html;charset=UTF-8");
        resp.getWriter().println("<p>Staff notices, page " + page + "</p>");
    }

    private void proxyAvatar(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        URL avatar = new URL(req.getParameter("avatarUrl"));
        resp.setContentType("image/png");
        try (InputStream in = avatar.openStream()) {
            in.transferTo(resp.getOutputStream());
        }
    }

    private void logout(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        req.getSession().invalidate();
        String next = req.getParameter("next");
        resp.sendRedirect(next != null ? next : "/portal/login");
    }
}
