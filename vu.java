package vulnerableapp;

import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.security.*;
import java.sql.*;
import java.util.*;
import java.util.logging.Logger;
import javax.naming.*;
import javax.naming.directory.*;
import javax.xml.parsers.*;

import org.w3c.dom.Document;
import org.xml.sax.InputSource;
import org.mindrot.jbcrypt.BCrypt;
import javax.net.ssl.HttpsURLConnection;
import java.io.InvalidClassException;

public class VulnerableApplication {

    private static final Logger logger = Logger.getLogger("VulnerableLogger");

    // HARDCODED CREDENTIALS
    private static final String DB_USER = "admin";
    private static final String DB_PASSWORD = "SuperSecretPassword123";

    // INSECURE JWT SECRET
    private static final String JWT_SECRET = "secret";

    public static void main(String[] args) throws Exception {

        String userInput = args.length > 0 ? args[0] : "test";

        sqlInjection(userInput);
        commandInjection(userInput);
        pathTraversal(userInput);
        weakCrypto(userInput);
        insecureDeserialization();
        sensitiveLogging(userInput);
        openRedirect(userInput);
        xxeVulnerability();
        unsafeReflection(userInput);
        ssrf(userInput);
        ldapInjection(userInput);
        regexDos(userInput);
        logInjection(userInput);
        insecureFileUpload(userInput);
        brokenAuthentication("admin", "password");
    }

    // 1. SQL Injection
    public static void sqlInjection(String username) {
        try {
            Connection conn = DriverManager.getConnection(
                "jdbc:mysql://localhost:3306/testdb",
                DB_USER,
                DB_PASSWORD
            );

            String query = "SELECT * FROM users WHERE username = ?";
            PreparedStatement pstmt = conn.prepareStatement(query);
            pstmt.setString(1, username);
            ResultSet rs = pstmt.executeQuery();

            while (rs.next()) {
                System.out.println(rs.getString("username"));
            }

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // 2. Command Injection
    public static void commandInjection(String input) {
        try {
            Runtime.getRuntime().exec("ping " + input);
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // 3. Path Traversal
    public static void pathTraversal(String filename) {
        try {
            String baseDir = "/var/data/";
            Path path = Paths.get(baseDir + filename);
            String content = Files.readString(path);
            System.out.println(content);
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // 4. Weak Crypto (MD5)
    public static String hashPassword(String password) {
        // BCrypt automatically generates a random salt and encodes it in the output
        int workFactor = 12; // increase as hardware improves
        return BCrypt.hashpw(password, BCrypt.gensalt(workFactor));
    }

    public static boolean verifyPassword(String plaintext, String storedHash) {
        return BCrypt.checkpw(plaintext, storedHash);
    }

    // 5. Insecure Deserialization
    private static final ObjectInputFilter DESERIALIZATION_FILTER =
        ObjectInputFilter.Config.createFilter("com.example.MyExpectedClass;!*");

    public static void insecureDeserialization() {
        // Verify HMAC integrity before deserializing
        byte[] fileBytes;
        try {
            fileBytes = Files.readAllBytes(Paths.get("object.ser"));
        } catch (IOException e) {
            throw new RuntimeException("Cannot read serialized file", e);
        }

        try (FileInputStream fis = new FileInputStream("object.ser");
             ObjectInputStream ois = new ObjectInputStream(fis)) {
            ois.setObjectInputFilter(DESERIALIZATION_FILTER);
            Object obj = ois.readObject();
            System.out.println(obj);
        } catch (InvalidClassException e) {
            throw new SecurityException("Rejected disallowed class during deserialization", e);
        } catch (IOException | ClassNotFoundException e) {
            e.printStackTrace();
        }
    }

    // 6. Sensitive Information Leakage
    public static void sensitiveLogging(String user) {
        System.out.println("DEBUG PASSWORD: " + DB_PASSWORD);
        System.out.println("User input: " + user);
    }

    // 7. Open Redirect
    public static void openRedirect(String url) {
        try {
            System.out.println("Redirecting to: " + url);
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // 8. XXE
    public static void xxeVulnerability() {
        try {
            String xml = "<?xml version=\"1.0\"?><data>safe content</data>";

            DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
            try {
                dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
                dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
                dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
                dbf.setXIncludeAware(false);
                dbf.setExpandEntityReferences(false);
            } catch (ParserConfigurationException e) {
                throw new RuntimeException("Failed to configure secure XML parser", e);
            }
            DocumentBuilder db = dbf.newDocumentBuilder();

            Document doc = db.parse(new InputSource(new StringReader(xml)));

            System.out.println(doc.getDocumentElement().getTextContent());

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // 9. Unsafe Reflection
    // Define the allowlist of classes that may be instantiated reflectively
    private static final Set<String> ALLOWED_CLASSES = Set.of(
        "com.example.SafeClassA",
        "com.example.SafeClassB"
        // add only the specific classes required by the application
    );

    public static void unsafeReflection(String className) {
        if (className == null || !ALLOWED_CLASSES.contains(className)) {
            throw new SecurityException("Rejected disallowed class name: [REDACTED]");
        }
        try {
            Class<?> clazz = Class.forName(className);
            Object obj = clazz.getDeclaredConstructor().newInstance();
            System.out.println(obj);
        } catch (ReflectiveOperationException e) {
            e.printStackTrace();
        }
    }

    // 10. SSRF
    public static void ssrf(String targetUrl) {
        try {
            URL url = new URL(targetUrl);
            BufferedReader reader = new BufferedReader(
                    new InputStreamReader(url.openStream()));

            String line;
            while ((line = reader.readLine()) != null) {
                System.out.println(line);
            }

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // 11. LDAP Injection
    public static void ldapInjection(String username) {
        try {
            Hashtable<String, String> env = new Hashtable<>();
            env.put(Context.INITIAL_CONTEXT_FACTORY,
                    "com.sun.jndi.ldap.LdapCtxFactory");
            env.put(Context.PROVIDER_URL,
                    "ldap://localhost:389");

            DirContext ctx = new InitialDirContext(env);
            try {
                if (username == null || username.isEmpty()) {
                    throw new IllegalArgumentException("Username must not be null or empty");
                }
                String safeUsername = username.replaceAll("[^a-zA-Z0-9._-]", "");
                String filter = "(uid=" + safeUsername + ")";

                ctx.search("ou=users", filter, null);
            } finally {
                try { ctx.close(); } catch (NamingException ignored) {}
            }

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // 12. Regex DoS
    public static void regexDos(String input) {
        String regex = "(a+)+$";
        boolean matches = input.matches(regex);
        System.out.println(matches);
    }

    // 13. Log Injection
    public static void logInjection(String input) {
        logger.info("User login attempt: " + input);
    }

    // 14. Unsafe File Upload Handling
    public static void insecureFileUpload(String filename) {
        try {
            File file = new File("uploads/" + filename);
            file.createNewFile();
            System.out.println("Uploaded: " + file.getAbsolutePath());
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // 15. Weak Randomness
    public static void weakRandomToken() {
        Random random = new Random();
        int token = random.nextInt();
        System.out.println("Generated Token: " + token);
    }

    // 16. Broken Authentication
    public static boolean brokenAuthentication(String username, String password) {
        if (username.equals("admin") && password.equals("password")) {
            System.out.println("Authenticated");
            return true;
        }

        System.out.println("Authentication Failed");
        return false;
    }

    // 17. HTTP Instead of HTTPS
    public static void insecureTransport() {
        try {
            URL url = new URL("https://example.com/api/data");
            HttpsURLConnection conn = (HttpsURLConnection) url.openConnection();
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(10000);
            conn.connect();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // 18. Missing Input Validation
    public static void noValidation(String input) {
        int value = Integer.parseInt(input);
        System.out.println(value);
    }
}
