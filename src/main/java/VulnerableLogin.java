
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpExchange;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;

public class VulnerableLogin {

    // Fake credentials for testing only
    private static final String DB_USERNAME = "test_admin";
    private static final String DB_PASSWORD = "FakePassword123!";

    public static void main(String[] args) throws Exception {

        HttpServer server = HttpServer.create(
                new InetSocketAddress("127.0.0.1", 8080), 0
        );

        server.createContext("/login", VulnerableLogin::login);

        server.start();

        System.out.println(
                "Test server: http://localhost:8080/login"
        );
    }

    private static String getParameter(
            String query, String name) {

        if (query == null) {
            return "";
        }

        for (String parameter : query.split("&")) {
            String[] pair = parameter.split("=", 2);

            if (pair.length == 2 && pair[0].equals(name)) {
                return URLDecoder.decode(
                        pair[1], StandardCharsets.UTF_8
                );
            }
        }

        return "";
    }

    public static void login(HttpExchange exchange)
            throws IOException {

        String query = exchange.getRequestURI().getRawQuery();

        String username = getParameter(query, "username");
        String password = getParameter(query, "password");

        boolean validUser = false;

        try {
            Connection connection =
                    DriverManager.getConnection(
                            "jdbc:mysql://localhost:3306/testdb",
                            DB_USERNAME,
                            DB_PASSWORD
                    );

            Statement statement =
                    connection.createStatement();

            // VULNERABILITY 1: SQL Injection
            String sql = "SELECT * FROM users WHERE username='"
                    + username + "' AND password='"
                    + password + "'";

            ResultSet result =
                    statement.executeQuery(sql);

            validUser = result.next();

            result.close();
            statement.close();
            connection.close();

        } catch (Exception e) {
            System.out.println("Database error: " + e);
        }

        String message;

        if (validUser) {
            message = "Login successful!";
        } else {
            message = "Login failed!";
        }

        // VULNERABILITY 2: Reflected XSS
        String html = "<html><body>"
                + "<h1>Login Result</h1>"
                + "<p>Welcome " + username + "</p>"
                + "<p>" + message + "</p>"
                + "</body></html>";

        exchange.getResponseHeaders().set(
                "Content-Type", "text/html; charset=UTF-8"
        );

        byte[] response =
                html.getBytes(StandardCharsets.UTF_8);

        exchange.sendResponseHeaders(200, response.length);

        try (OutputStream os =
                     exchange.getResponseBody()) {
            os.write(response);
        }
    }
}
