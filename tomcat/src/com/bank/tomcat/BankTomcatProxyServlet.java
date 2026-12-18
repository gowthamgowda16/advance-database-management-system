package com.bank.tomcat;

import jakarta.servlet.*;
import jakarta.servlet.http.*;
import java.io.*;
import java.net.*;
import java.util.*;

/**
 * BankTomcatProxyServlet
 * Integrates the Python Flask Bank Management System with Apache Tomcat 10.
 * Automatically checks and launches the Python backend on demand,
 * forwards requests with cookies, sessions, CSRF headers, and rewrites URLs.
 */
public class BankTomcatProxyServlet extends HttpServlet {

    private static final String BACKEND_HOST = "http://127.0.0.1:5000";
    private static Process pythonProcess = null;

    @Override
    public void init() throws ServletException {
        System.out.println("[Apex Bank Tomcat] Initializing Bank Management System Gateway...");
        ensureBackendRunning();
    }

    private synchronized void ensureBackendRunning() {
        if (isBackendHealthy()) {
            System.out.println("[Apex Bank Tomcat] Flask backend is running on " + BACKEND_HOST);
            return;
        }

        try {
            System.out.println("[Apex Bank Tomcat] Flask backend not detected. Launching python app.py from C:\\gowtham\\bank ...");
            ProcessBuilder pb = new ProcessBuilder("python", "app.py");
            pb.directory(new File("C:\\gowtham\\bank"));
            pb.redirectErrorStream(true);
            pythonProcess = pb.start();

            // Wait up to 5 seconds for backend to become healthy
            for (int i = 0; i < 10; i++) {
                Thread.sleep(500);
                if (isBackendHealthy()) {
                    System.out.println("[Apex Bank Tomcat] Flask backend successfully started!");
                    return;
                }
            }
        } catch (Exception e) {
            System.err.println("[Apex Bank Tomcat] Warning: Could not auto-launch python: " + e.getMessage());
        }
    }

    private boolean isBackendHealthy() {
        try {
            HttpURLConnection conn = (HttpURLConnection) new URI(BACKEND_HOST + "/login").toURL().openConnection();
            conn.setConnectTimeout(800);
            conn.setReadTimeout(800);
            conn.setRequestMethod("GET");
            int code = conn.getResponseCode();
            return (code >= 200 && code < 500);
        } catch (Exception e) {
            return false;
        }
    }

    @Override
    protected void service(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        String contextPath = req.getContextPath(); // e.g. /bank
        String requestURI = req.getRequestURI();   // e.g. /bank/login
        String pathInfo = requestURI.substring(contextPath.length());
        if (pathInfo.isEmpty()) {
            pathInfo = "/";
        }

        String queryString = req.getQueryString();
        String targetUrl = BACKEND_HOST + pathInfo + (queryString != null ? "?" + queryString : "");

        HttpURLConnection backendConn = null;
        try {
            URI uri = new URI(targetUrl);
            backendConn = (HttpURLConnection) uri.toURL().openConnection();
            backendConn.setRequestMethod(req.getMethod());
            backendConn.setInstanceFollowRedirects(false);
            backendConn.setConnectTimeout(5000);
            backendConn.setReadTimeout(15000);

            // Copy Request Headers
            Enumeration<String> headerNames = req.getHeaderNames();
            while (headerNames.hasMoreElements()) {
                String headerName = headerNames.nextElement();
                if ("Host".equalsIgnoreCase(headerName) || "Connection".equalsIgnoreCase(headerName)) {
                    continue;
                }
                Enumeration<String> values = req.getHeaders(headerName);
                while (values.hasMoreElements()) {
                    backendConn.addRequestProperty(headerName, values.nextElement());
                }
            }

            // Set Reverse Proxy Information for Flask ProxyFix
            backendConn.setRequestProperty("X-Forwarded-Prefix", contextPath);
            backendConn.setRequestProperty("X-Forwarded-Host", req.getHeader("Host") != null ? req.getHeader("Host") : "localhost:8080");
            backendConn.setRequestProperty("X-Forwarded-Proto", req.getScheme());
            backendConn.setRequestProperty("X-Forwarded-For", req.getRemoteAddr());

            // Handle Request Body for POST / PUT
            if ("POST".equalsIgnoreCase(req.getMethod()) || "PUT".equalsIgnoreCase(req.getMethod())) {
                backendConn.setDoOutput(true);
                try (InputStream in = req.getInputStream(); OutputStream out = backendConn.getOutputStream()) {
                    byte[] buffer = new byte[8192];
                    int bytesRead;
                    while ((bytesRead = in.read(buffer)) != -1) {
                        out.write(buffer, 0, bytesRead);
                    }
                    out.flush();
                }
            }

            int responseCode = backendConn.getResponseCode();
            resp.setStatus(responseCode);

            // Copy Response Headers
            Map<String, List<String>> headerFields = backendConn.getHeaderFields();
            for (Map.Entry<String, List<String>> entry : headerFields.entrySet()) {
                String key = entry.getKey();
                if (key == null) continue;

                for (String val : entry.getValue()) {
                    if ("Location".equalsIgnoreCase(key)) {
                        // Rewrite redirect location to preserve Tomcat context path (/bank)
                        if (val.startsWith(BACKEND_HOST)) {
                            val = contextPath + val.substring(BACKEND_HOST.length());
                        } else if (val.startsWith("/") && !val.startsWith(contextPath + "/")) {
                            val = contextPath + val;
                        }
                        resp.setHeader(key, val);
                    } else if ("Set-Cookie".equalsIgnoreCase(key)) {
                        // Ensure cookie path covers the Tomcat context
                        if (val.contains("Path=/") && !val.contains("Path=" + contextPath)) {
                            val = val.replace("Path=/", "Path=" + contextPath + "/");
                        }
                        resp.addHeader(key, val);
                    } else {
                        resp.addHeader(key, val);
                    }
                }
            }

            // Copy Response Stream
            InputStream respStream = (responseCode >= 400) ? backendConn.getErrorStream() : backendConn.getInputStream();
            if (respStream != null) {
                try (InputStream in = respStream; OutputStream out = resp.getOutputStream()) {
                    byte[] buffer = new byte[8192];
                    int bytesRead;
                    while ((bytesRead = in.read(buffer)) != -1) {
                        out.write(buffer, 0, bytesRead);
                    }
                    out.flush();
                }
            }

        } catch (ConnectException ce) {
            // Backend offline - render friendly status page
            renderBackendUnavailablePage(resp, contextPath);
        } catch (Exception e) {
            resp.setContentType("text/html;charset=UTF-8");
            resp.getWriter().println("<html><body style='font-family:sans-serif;padding:2rem;'>");
            resp.getWriter().println("<h2>Apex Bank Gateway Error</h2>");
            resp.getWriter().println("<p>An error occurred forwarding request to backend: " + e.getMessage() + "</p>");
            resp.getWriter().println("<p><a href='" + contextPath + "/'>Retry Request</a></p>");
            resp.getWriter().println("</body></html>");
        } finally {
            if (backendConn != null) {
                backendConn.disconnect();
            }
        }
    }

    private void renderBackendUnavailablePage(HttpServletResponse resp, String contextPath) throws IOException {
        resp.setStatus(HttpServletResponse.SC_SERVICE_UNAVAILABLE);
        resp.setContentType("text/html;charset=UTF-8");
        PrintWriter out = resp.getWriter();
        out.println("<!DOCTYPE html><html><head>");
        out.println("<meta charset='UTF-8'><meta name='viewport' content='width=device-width, initial-scale=1.0'>");
        out.println("<meta http-equiv='refresh' content='2'>");
        out.println("<title>Apex Bank — Starting Up...</title>");
        out.println("<style>");
        out.println("body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0f172a; color: #ffffff; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 1.5rem; }");
        out.println(".card { background: #1e293b; border: 1px solid #334155; border-radius: 16px; padding: 2.5rem; max-width: 480px; width: 100%; text-align: center; box-shadow: 0 20px 25px -5px rgba(0,0,0,0.5); }");
        out.println(".spinner { width: 40px; height: 40px; border: 4px solid rgba(13,148,136,0.2); border-top-color: #14b8a6; border-radius: 50%; animation: spin 0.8s linear infinite; margin: 0 auto 1.5rem auto; }");
        out.println("@keyframes spin { to { transform: rotate(360deg); } }");
        out.println("h2 { color: #ffffff; margin-bottom: 0.5rem; font-size: 1.5rem; }");
        out.println("p { color: #94a3b8; font-size: 0.9rem; line-height: 1.5; margin-bottom: 1.5rem; }");
        out.println(".btn { display: inline-block; background: #0d9488; color: #ffffff; padding: 0.65rem 1.25rem; border-radius: 8px; text-decoration: none; font-weight: 600; font-size: 0.9rem; }");
        out.println("</style></head><body>");
        out.println("<div class='card'>");
        out.println("<div class='spinner'></div>");
        out.println("<h2>Connecting to Apex Bank Backend</h2>");
        out.println("<p>Apache Tomcat is initializing the Python Flask web server at <code>http://127.0.0.1:5000</code>.<br>This page will automatically refresh in 2 seconds.</p>");
        out.println("<p style='font-size: 0.8rem; color: #64748b;'>Alternatively, start the server in terminal using:<br><code>python C:\\gowtham\\bank\\app.py</code></p>");
        out.println("<a href='" + contextPath + "/login' class='btn'>Refresh Now</a>");
        out.println("</div></body></html>");
    }

    @Override
    public void destroy() {
        if (pythonProcess != null && pythonProcess.isAlive()) {
            System.out.println("[Apex Bank Tomcat] Stopping Python backend process...");
            pythonProcess.destroy();
        }
    }
}

