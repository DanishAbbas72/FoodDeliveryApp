
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.security.MessageDigest;
import java.nio.charset.StandardCharsets;

public class VulnerableDemo {

    // VULNERABILITY 1: Hardcoded credentials
    // FAKE CREDENTIALS FOR SECURITY TESTING ONLY
    private static final String DB_USER = "demo_admin";
    private static final String DB_PASSWORD = "DemoPassword123!";

    private static final String API_KEY =
            "demo-api-key-not-real-123456789";

    // VULNERABILITY 2: Hardcoded database credentials
    public static Connection getConnection() throws Exception {
        return DriverManager.getConnection(
                "jdbc:mysql://localhost:3306/testdb",
                DB_USER,
                DB_PASSWORD
        );
    }

    // VULNERABILITY 3: SQL Injection
    public static void findUser(
            Connection connection, String username
    ) throws Exception {

        Statement statement = connection.createStatement();

        String query = "SELECT * FROM users WHERE username = '"
                + username + "'";

        ResultSet result = statement.executeQuery(query);

        while (result.next()) {
            System.out.println(result.getString("username"));
        }
    }

    // VULNERABILITY 4: Weak password hashing (MD5)
    public static byte[] hashPassword(String password)
            throws Exception {

        MessageDigest md = MessageDigest.getInstance("MD5");

        return md.digest(
                password.getBytes(StandardCharsets.UTF_8)
        );
    }

    // VULNERABILITY 5: Sensitive information logging
    public static void logCredentials() {
        System.out.println("Database password: " + DB_PASSWORD);
        System.out.println("API key: " + API_KEY);
    }

    public static void main(String[] args) {
        System.out.println("SonarQube Security Test");
        logCredentials();
    }
}
